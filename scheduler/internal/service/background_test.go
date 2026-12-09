package service_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// bg is a background job document: one step of the stand-in fetch tool, in the background lane.
func (e *env) bg(id string, prio int, extra ...string) string {
	args := []string{"exp1", "--marker", e.marker, "--ignore-server"}
	args = append(args, extra...)
	return fmt.Sprintf(`{"id":%q,"owner":"tester","priority":%d,"lane":"background","steps":[{"tool":"fetch","args":%s}]}`, id, prio, jsonList(args))
}

func jsonList(items []string) string {
	out := "["
	for i, s := range items {
		if i > 0 {
			out += ","
		}
		out += fmt.Sprintf("%q", s)
	}
	return out + "]"
}

// A background job runs beside the main job: it does not wait for it, and it never installs
// or restarts the model server.
func TestBackgroundJobRunsWhileTheMainJobRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("m1", ram16, 5, "--spans", "6", "--sleep", "0.5")
	e.submit(e.bg("b1", 0, "--spans", "2"))
	e.run(e.is("b1", domain.JobDone), nil)
	if m1 := e.job("m1"); m1.State == domain.JobDone {
		t.Errorf("the main job had finished before the background job: they did not run together")
	}
	b1 := e.job("b1")
	eq(t, "lane", b1.Spec.LaneName(), domain.LaneBackground)
	eq(t, "steps", outcomes(b1), domain.OutcomeOK)
	eq(t, "restarted", b1.Run.Restarted, false)
	eq(t, "server configuration installed", b1.Run.ServerSHA, "")
	s := service.Summarize(b1)
	eq(t, "summary lane", s.Lane, domain.LaneBackground)
	eq(t, "summary server", s.Server, "any")
	eq(t, "main summary has no lane", service.Summarize(e.job("m1")).Lane, "")
	if n := len(e.note.all()); n == 0 {
		t.Error("nothing was posted")
	}
	if !contains(e.note.titles(), "nexus job started b1") {
		t.Errorf("the start of the background job is not posted: %v", e.note.titles())
	}
	for _, n := range e.note.all() {
		if n.Title == "nexus job started b1" {
			eq(t, "lane in the start message", n.Body["lane"], any("background"))
		}
	}
}

// limits.background_slots bounds the background jobs that run at once.
func TestBackgroundSlotsLimitTheLane(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Policy.BackgroundSlots = 2
	e.build()
	for _, id := range []string{"b1", "b2", "b3"} {
		e.submit(e.bg(id, 0, "--spans", "3", "--sleep", "0.3"))
	}
	q, err := e.svc.Queue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "background jobs waiting", q.BackgroundPending, 3)
	eq(t, "slots", q.BackgroundSlots, 2)
	most := 0
	stepSince := false
	e.run(func() bool {
		if q, err := e.svc.Queue(ctx); err == nil && len(q.Background) > most {
			most = len(q.Background)
		}
		if q, err := e.svc.Queue(ctx); err == nil {
			for _, r := range q.Background {
				// the step's own start: set once a step runs, never before the job's
				if r.Step != "" && r.StepSince != nil && r.Since != nil && !r.StepSince.Before(*r.Since) {
					stepSince = true
				}
			}
		}
		return e.job("b1").State == domain.JobDone && e.job("b2").State == domain.JobDone && e.job("b3").State == domain.JobDone
	}, nil)
	eq(t, "most background jobs at once", most, 2)
	if !stepSince {
		t.Error("a running background job reported no step_since")
	}
}

// A pause of the queue stops both lanes: what runs finishes, nothing new starts.
func TestPauseStopsBothLanes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("m1", ram16, 5, "--spans", "3", "--sleep", "0.3")
	e.submit(e.bg("b1", 0, "--spans", "3", "--sleep", "0.3"))
	e.add("m2", ram8, 1)
	e.submit(e.bg("b2", 0))
	paused, since := false, time.Time{}
	settled := func() bool {
		if !paused && e.job("m1").State == domain.JobRunning && e.job("b1").State == domain.JobRunning {
			paused = true
			_ = e.svc.Pause(ctx)
		}
		if !paused || e.job("m1").State != domain.JobDone || e.job("b1").State != domain.JobDone {
			return false
		}
		if since.IsZero() {
			since = time.Now()
		}
		return time.Since(since) > 600*time.Millisecond
	}
	e.run(settled, nil)
	eq(t, "main job waiting", e.job("m2").State, domain.JobPending)
	eq(t, "background job waiting", e.job("b2").State, domain.JobPending)
	e.assertBaseline()
	_ = e.svc.Resume(ctx)
	e.run(func() bool {
		return e.job("m2").State == domain.JobDone && e.job("b2").State == domain.JobDone
	}, nil)
	eq(t, "main job after resume", e.job("m2").State, domain.JobDone)
	eq(t, "background job after resume", e.job("b2").State, domain.JobDone)
}

// A background job is cancelled like a main one, and nothing is restored for it.
func TestCancelBackgroundJobWhileItRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.submit(e.bg("b1", 0, "--spans", "6", "--sleep", "0.3"))
	e.run(e.is("b1", domain.JobCancelled), func() {
		if _, err := e.svc.Cancel(ctx, "b1"); err != nil {
			t.Errorf("cancel: %v", err)
		}
	})
	b1 := e.job("b1")
	eq(t, "state", b1.State, domain.JobCancelled)
	eq(t, "step outcome", outcomes(b1), domain.OutcomeCancelled)
	eq(t, "restarted", b1.Run.Restarted, false)
}

// A background job pauses and resumes. The pause takes effect between its two steps (a tool
// that reports no progress is stopped only when its step ends), and the second step runs after
// the resume.
func TestBackgroundJobPauseAndResume(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	args := jsonList([]string{"exp1", "--marker", e.marker, "--ignore-server", "--spans", "3", "--sleep", "0.3"})
	e.submit(fmt.Sprintf(`{"id":"b1","owner":"tester","lane":"background","steps":[{"tool":"fetch","args":%s},{"tool":"fetch","args":%s}]}`, args, args))
	e.run(e.is("b1", domain.JobPaused), func() {
		res, err := e.svc.PauseJob(ctx, "b1", "", "")
		if err != nil || res.Server != domain.ServerHold {
			t.Errorf("pause: %+v %v", res, err)
		}
	})
	b1 := e.job("b1")
	eq(t, "first step", b1.Run.Steps[0].Outcome, domain.OutcomeOK)
	eq(t, "second step not started", b1.Run.Steps[1].Outcome, "")
	if _, err := e.svc.ResumeJob(ctx, "b1"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("b1", domain.JobDone), nil)
	b1 = e.job("b1")
	eq(t, "done after the resume", b1.State, domain.JobDone)
	eq(t, "second step", b1.Run.Steps[1].Outcome, domain.OutcomeOK)
	eq(t, "first step was not run again", b1.Run.Steps[0].Resumes, 0)
}

// A stop of the daemon mid-step: the next daemon takes the background job up, as it does a
// main one, and counts the resume.
func TestBackgroundJobSurvivesARestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.submit(e.bg("b1", 0, "--spans", "4", "--sleep", "0.5"))
	firstSpan := func() bool {
		d, err := e.svc.Get(context.Background(), "b1")
		return err == nil && len(d.Spans) >= 1
	}
	e.run(firstSpan, nil) // the runner is stopped mid-step
	b1 := e.job("b1")
	eq(t, "state after the stop", b1.State, domain.JobRunning)
	eq(t, "outcome after the stop", outcomes(b1), domain.OutcomeInterrupted)
	e.build() // the next daemon start
	e.run(e.is("b1", domain.JobDone), nil)
	b1 = e.job("b1")
	eq(t, "state", b1.State, domain.JobDone)
	eq(t, "resumes", b1.Run.Resumes, 1)
	eq(t, "exit", *b1.Run.Steps[0].Exit, 0)
	eq(t, "span files", len(spanFiles(b1, 0)), 4)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
