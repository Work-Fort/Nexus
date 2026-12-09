package service_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// stepWith waits (inside a run hook) until the running step of a job satisfies ok.
func (e *env) stepWith(id string, ok func(domain.StepResult) bool) {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for _, s := range e.job(id).Run.Steps {
			if s.Outcome == domain.OutcomeRunning && ok(s) {
				return
			}
		}
	}
	e.t.Errorf("the step of %s never got that far", id)
}

func (e *env) is(id string, state domain.JobState) func() bool {
	return func() bool { return e.job(id).State == state }
}

func count(titles []string, title string) int {
	n := 0
	for _, t := range titles {
		if t == title {
			n++
		}
	}
	return n
}

func spanFiles(j *domain.Job, step int) map[string]time.Time {
	out := map[string]time.Time{}
	entries, _ := os.ReadDir(filepath.Join(j.Run.Steps[step].Out, "spans"))
	for _, en := range entries {
		if fi, err := en.Info(); err == nil && strings.HasSuffix(en.Name(), ".json") {
			out[en.Name()] = fi.ModTime()
		}
	}
	return out
}

// A graceful pause stops the tool when it has finished the unit it is on. With "hold" the
// variant stays installed and nothing else runs, also across a daemon restart.
func TestPauseJobGracefulHoldAndResume(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("g1", ram16, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.add("other", ram8, 1)
	e.run(e.is("g1", domain.JobPaused), func() {
		e.stepWith("g1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		res, err := e.svc.PauseJob(ctx, "g1", "", "")
		if err != nil || res.Wait != "unit" || res.LosesUnit || res.RestartsStep || res.Server != domain.ServerHold {
			t.Errorf("pause: %+v %v", res, err)
		}
	})
	g1 := e.job("g1")
	step := g1.Run.Steps[0]
	before := spanFiles(g1, 0)
	eq(t, "outcome", step.Outcome, domain.OutcomePaused)
	eq(t, "pid", step.PID, 0)
	if step.Progress == nil || step.Progress.Done != len(before) || len(before) < 3 || len(before) >= 12 {
		t.Errorf("paused with progress %+v and %d span files: want a stop right after a finished unit", step.Progress, len(before))
	}
	if g1.Run.Pause == nil || g1.Run.Pause.Server != domain.ServerHold || g1.Run.Pause.Step != step.Name || g1.Run.Pause.Mode != domain.PauseGraceful {
		t.Errorf("pause record: %+v", g1.Run.Pause)
	}
	// the runner was stopped (as a daemon stop does): a held job keeps its variant
	eq(t, "unit while held", e.unitSHA(), e.variantSHA(ram16))
	restarts := len(e.restarts())

	e.build() // a daemon restart while the job is paused
	end := time.Now().Add(700 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	eq(t, "state after a restart", e.job("g1").State, domain.JobPaused)
	eq(t, "the other job while held", e.job("other").State, domain.JobPending)
	eq(t, "restarts while held", len(e.restarts()), restarts)
	eq(t, "unit after a restart", e.unitSHA(), e.variantSHA(ram16))
	q, err := e.svc.Queue(ctx)
	if err != nil || q.HeldBy != "g1" || len(q.PausedJobs) != 1 || q.PausedJobs[0].ID != "g1" || q.PausedJobs[0].ResumeRequested {
		t.Errorf("queue state: held by %q, paused %+v, %v", q.HeldBy, q.PausedJobs, err)
	}
	order, _ := e.svc.Order(ctx)
	for _, en := range order {
		if en.StartsInSeconds != nil {
			t.Errorf("a start time is promised for %s while a paused job holds the server", en.ID)
		}
	}
	if _, err := e.svc.PauseJob(ctx, "g1", "", ""); !errors.Is(err, domain.ErrNotRunning) {
		t.Errorf("pause of a paused job: %v", err)
	}

	res, err := e.svc.ResumeJob(ctx, "g1")
	if err != nil || res.Withdrawn || res.RestartsStep || res.Step != step.Name {
		t.Errorf("resume: %+v %v", res, err)
	}
	e.run(func() bool { return e.job("g1").State == domain.JobDone && e.queueEmpty() }, nil)
	g1 = e.job("g1")
	eq(t, "state", g1.State, domain.JobDone)
	eq(t, "step resumes", g1.Run.Steps[0].Resumes, 1)
	eq(t, "job resumes (crash recoveries)", g1.Run.Resumes, 0)
	eq(t, "outcome", outcomes(g1), domain.OutcomeOK)
	after := spanFiles(g1, 0)
	eq(t, "span files", len(after), 12)
	for name, mod := range before {
		if !after[name].Equal(mod) {
			t.Errorf("finished span %s was redone", name)
		}
	}
	if g1.Run.Pause != nil {
		t.Error("the pause record was kept after the resume")
	}
	titles := e.note.titles()
	spans := 0
	for _, title := range titles {
		if strings.HasPrefix(title, "nexus span") && strings.Contains(title, "g1") {
			spans++
		}
	}
	eq(t, "job paused posts", count(titles, "nexus job paused g1"), 1)
	eq(t, "job resumed posts", count(titles, "nexus job resumed g1"), 1)
	eq(t, "job started posts", count(titles, "nexus job started g1"), 1)
	// the variant was still installed: resuming needs no restart
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{e.variantSHA(ram16), e.variantSHA(ram8), e.baseSHA}, " "))
	eq(t, "other", e.job("other").State, domain.JobDone)
	e.assertBaseline()
	eq(t, "span posts", spans, 12)
}

// A tool that reports no progress is not stopped mid-step: the pause waits for the step.
func TestPauseJobGracefulWithoutProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	doc := fmt.Sprintf(`{"id":"two","owner":"tester","priority":0,"server":%s,"steps":[
		{"tool":"fake","args":["exp1","--marker",%q,"--spans","3","--sleep","0.3"]},
		{"tool":"fake","args":["exp3","--marker",%q,"--spans","2","--sleep","0.1"]}]}`, ram16, e.marker, e.marker)
	e.submit(doc)
	sawPausing := false
	e.run(e.is("two", domain.JobPaused), func() {
		res, err := e.svc.PauseJob(ctx, "two", domain.PauseGraceful, domain.ServerHold)
		if err != nil || res.Wait != "unit-or-step" {
			t.Errorf("pause: %+v %v", res, err)
		}
		for i := 0; i < 50 && !sawPausing; i++ {
			q, _ := e.svc.Queue(ctx)
			sawPausing = q != nil && q.Pausing == "step"
			time.Sleep(20 * time.Millisecond)
		}
	})
	if !sawPausing {
		t.Error("the queue state never said that a pause waits for the step")
	}
	two := e.job("two")
	eq(t, "first step", two.Run.Steps[0].Outcome, domain.OutcomeOK)
	eq(t, "first step spans", len(spanFiles(two, 0)), 3)
	eq(t, "second step", two.Run.Steps[1].Outcome, "")
	if two.Run.Pause == nil || two.Run.Pause.Step != "" {
		t.Errorf("pause record: %+v", two.Run.Pause)
	}
	if _, err := e.svc.ResumeJob(ctx, "two"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("two", domain.JobDone), nil)
	two = e.job("two")
	eq(t, "outcomes", outcomes(two), "ok ok")
	eq(t, "step resumes", two.Run.Steps[0].Resumes+two.Run.Steps[1].Resumes, 0)
	inv, _ := os.ReadFile(filepath.Join(two.Run.Steps[0].Out, "invocations"))
	eq(t, "the first step ran", strings.Count(string(inv), "\n"), 1)

	// with nothing after the step there is nothing to pause: the job just finishes
	e.add("one", ram16, 0, "--spans", "3", "--sleep", "0.2")
	e.run(e.is("one", domain.JobDone), func() {
		if _, err := e.svc.PauseJob(ctx, "one", "", ""); err != nil {
			t.Error(err)
		}
	})
	if _, pending, _ := e.store.GetSetting(ctx, "job_pause"); pending {
		t.Error("the pause request outlived its job")
	}

	// a pause that has not happened yet can be taken back
	e.add("back", ram16, 0, "--spans", "4", "--sleep", "0.2")
	e.run(e.is("back", domain.JobDone), func() {
		if _, err := e.svc.PauseJob(ctx, "back", "", ""); err != nil {
			t.Error(err)
		}
		if res, err := e.svc.ResumeJob(ctx, "back"); err != nil || !res.Withdrawn {
			t.Errorf("taking the pause back: %+v %v", res, err)
		}
	})
	eq(t, "paused posts", count(e.note.titles(), "nexus job paused back"), 0)
}

// "now" stops at once; "yield" restores the baseline and lets other jobs run.
func TestPauseJobNowYield(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("n1", ram16, 5, "--spans", "8", "--sleep", "0.3", "--progress", "yes")
	e.add("o1", ram8, 1)
	e.run(func() bool { return e.job("n1").State == domain.JobPaused && e.job("o1").State == domain.JobDone }, func() {
		e.stepWith("n1", func(s domain.StepResult) bool { return s.Spans >= 1 })
		res, err := e.svc.PauseJob(ctx, "n1", domain.PauseNow, domain.ServerYield)
		if err != nil || !res.LosesUnit || res.RestartsStep || res.Wait != "" {
			t.Errorf("pause: %+v %v", res, err)
		}
	})
	n1 := e.job("n1")
	eq(t, "outcome", n1.Run.Steps[0].Outcome, domain.OutcomePaused)
	if n := len(spanFiles(n1, 0)); n < 1 || n >= 8 {
		t.Errorf("%d span files at the pause", n)
	}
	eq(t, "restarts with the yield", strings.Join(e.restarts(), " "), strings.Join([]string{e.variantSHA(ram16), e.baseSHA, e.variantSHA(ram8), e.baseSHA}, " "))
	if q, _ := e.svc.Queue(ctx); q.HeldBy != "" || len(q.PausedJobs) != 1 || q.PausedJobs[0].Server != domain.ServerYield {
		t.Errorf("queue state: held by %q, paused %+v", q.HeldBy, q.PausedJobs)
	}
	e.assertBaseline()

	// the queue's own pause keeps a resumed job waiting
	_ = e.svc.Pause(ctx)
	if res, err := e.svc.ResumeJob(ctx, "n1"); err != nil || !res.QueuePaused {
		t.Errorf("resume under a paused queue: %+v %v", res, err)
	}
	end := time.Now().Add(500 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	eq(t, "state while the queue is paused", e.job("n1").State, domain.JobPaused)
	_ = e.svc.Resume(ctx)
	e.run(e.is("n1", domain.JobDone), nil)
	n1 = e.job("n1")
	eq(t, "step resumes", n1.Run.Steps[0].Resumes, 1)
	eq(t, "span files", len(spanFiles(n1, 0)), 8)
	if got := e.restarts(); len(got) < 5 || got[4] != e.variantSHA(ram16) {
		t.Errorf("restarts %v: the variant has to be installed again on resume", got)
	}
	e.assertBaseline()
}

func TestPauseJobToolThatCannotResume(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.submit(e.doc("p1", ram16, 0, "plain", "--spans", "4", "--sleep", "0.3"))
	e.run(e.is("p1", domain.JobPaused), func() {
		e.stepWith("p1", func(s domain.StepResult) bool { return s.Spans >= 1 })
		if _, err := e.svc.PauseJob(ctx, "p1", domain.PauseGraceful, ""); !errors.Is(err, domain.ErrPauseNotResumable) {
			t.Errorf("graceful pause of a tool that cannot resume: %v", err)
		}
		if res, err := e.svc.PauseJob(ctx, "p1", domain.PauseNow, ""); err != nil || !res.RestartsStep {
			t.Errorf("pause now: %+v %v", res, err)
		}
	})
	if res, err := e.svc.ResumeJob(ctx, "p1"); err != nil || !res.RestartsStep {
		t.Errorf("resume: %+v %v", res, err)
	}
	e.run(e.is("p1", domain.JobDone), nil)
	p1 := e.job("p1")
	eq(t, "step resumes", p1.Run.Steps[0].Resumes, 1)
	inv, _ := os.ReadFile(filepath.Join(p1.Run.Steps[0].Out, "invocations"))
	eq(t, "the tool was started", strings.Count(string(inv), "\n"), 2)
	e.assertBaseline()
}

func TestCancelAPausedJobAndRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("c1", ram16, 5, "--spans", "50", "--sleep", "0.3")
	e.add("later", ram16, 1, "--spans", "1")
	if _, err := e.svc.PauseJob(ctx, "c1", "", ""); !errors.Is(err, domain.ErrNotRunning) {
		t.Errorf("pause of a pending job: %v", err)
	}
	if _, err := e.svc.ResumeJob(ctx, "c1"); !errors.Is(err, domain.ErrNotPaused) {
		t.Errorf("resume of a pending job: %v", err)
	}
	if _, err := e.svc.PauseJob(ctx, "c1", "soon", ""); !errors.Is(err, domain.ErrBadPause) {
		t.Errorf("unknown mode: %v", err)
	}
	if _, err := e.svc.PauseJob(ctx, "nobody", "", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown job: %v", err)
	}
	e.run(e.is("c1", domain.JobPaused), func() {
		if _, err := e.svc.PauseJob(ctx, "c1", domain.PauseNow, domain.ServerHold); err != nil {
			t.Error(err)
		}
	})
	eq(t, "unit while held", e.unitSHA(), e.variantSHA(ram16))
	if j, err := e.svc.Cancel(ctx, "c1"); err != nil || !j.CancelRequested {
		t.Fatalf("cancel of a paused job: %v", err)
	}
	e.run(func() bool { return e.job("c1").State == domain.JobCancelled && e.queueEmpty() }, nil)
	c1 := e.job("c1")
	eq(t, "outcome", outcomes(c1), domain.OutcomeCancelled)
	eq(t, "error", c1.Error, domain.CodeCancelled)
	eq(t, "the job behind it", e.job("later").State, domain.JobDone)
	eq(t, "cancelled posts", count(e.note.titles(), "nexus job cancelled c1"), 1)
	if q, _ := e.svc.Queue(ctx); q.HeldBy != "" || len(q.PausedJobs) != 0 {
		t.Errorf("queue state after the cancel: %+v", q.PausedJobs)
	}
	e.assertBaseline()
}

// A job that yielded the server gave its turn away: on resume it waits in the order by its
// priority. A job that holds the server runs next, whatever waits.
func TestYieldedJobResumesInItsTurn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("low", ram16, 0, "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	e.run(e.is("low", domain.JobPaused), func() {
		e.stepWith("low", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "low", "", domain.ServerYield); err != nil {
			t.Error(err)
		}
	})
	kept := len(spanFiles(e.job("low"), 0))
	e.add("high", ram8, 9, "--spans", "3", "--sleep", "0.2")
	e.add("same", ram16, 0) // same priority and configuration as the paused job, submitted later
	e.add("lower", `"baseline"`, -5)
	res, err := e.svc.ResumeJob(ctx, "low")
	if err != nil || !res.InTurn || res.Ahead != 1 || res.RestartsStep {
		t.Fatalf("resume: %+v %v", res, err)
	}
	order, err := e.svc.Order(ctx)
	if err != nil || len(order) != 4 {
		t.Fatalf("order: %+v %v", order, err)
	}
	got := ""
	for _, en := range order {
		got += en.ID
		if en.Resumes {
			got += "(resumes)"
		}
		got += " "
	}
	eq(t, "the order view", got, "high low(resumes) same lower ")
	if q, _ := e.svc.Queue(ctx); len(q.PausedJobs) != 1 || !q.PausedJobs[0].ResumeRequested {
		t.Errorf("paused jobs: %+v", q.PausedJobs)
	}
	e.write("order.log", "")
	e.runAll()
	for _, id := range []string{"high", "low", "same", "lower"} {
		eq(t, id, e.job(id).State, domain.JobDone)
	}
	high, low, same := e.job("high"), e.job("low"), e.job("same")
	if !high.FinishedAt.Before(*low.Run.Steps[0].FinishedAt) || !low.FinishedAt.Before(*same.StartedAt) {
		t.Errorf("ran out of turn: high finished %v, low finished %v, same started %v", high.FinishedAt, low.FinishedAt, same.StartedAt)
	}
	eq(t, "resumes", low.Run.Steps[0].Resumes, 1)
	eq(t, "spans", len(spanFiles(low, 0)), 30)
	if kept < 3 {
		t.Errorf("only %d spans were kept across the pause", kept)
	}
	e.assertBaseline()

	// the plain pause: the job is the runner's and runs next, ahead of a higher priority
	e.add("held", ram16, 0, "--spans", "20", "--sleep", "0.2", "--progress", "yes")
	e.run(e.is("held", domain.JobPaused), func() {
		e.stepWith("held", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		if _, err := e.svc.PauseJob(ctx, "held", "", ""); err != nil {
			t.Error(err)
		}
	})
	e.add("high2", ram8, 9)
	res, err = e.svc.ResumeJob(ctx, "held")
	if err != nil || res.InTurn {
		t.Fatalf("resume of a held job: %+v %v", res, err)
	}
	if order, _ := e.svc.Order(ctx); len(order) != 1 || order[0].ID != "high2" || order[0].Resumes {
		t.Errorf("a held job is not in the order view: %+v", order)
	}
	e.runAll()
	if held, high2 := e.job("held"), e.job("high2"); held.State != domain.JobDone || !held.FinishedAt.Before(*high2.StartedAt) {
		t.Errorf("the held job did not run first: %v %v", held.FinishedAt, high2.StartedAt)
	}
}

// The reply to a pause says what will happen, also before the tool has reported anything.
func TestPauseReplyBeforeTheFirstProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("early", `"baseline"`, 0, "--spans", "12", "--sleep", "0.6", "--progress", "yes")
	var first *service.PauseResult
	e.run(e.is("early", domain.JobPaused), func() {
		// the hook runs as soon as the step runs: nothing is reported yet
		res, err := e.svc.PauseJob(ctx, "early", "", "")
		if err != nil {
			t.Error(err)
		}
		first = res
	})
	if first == nil || (first.Wait != "unit-or-step" && first.Wait != "unit") {
		t.Fatalf("reply: %+v", first)
	}
	step := e.job("early").Run.Steps[0]
	if step.Progress == nil || step.Progress.Done == 0 || step.Progress.Done >= 12 || !step.ProgressSeen {
		t.Errorf("paused at %+v: want a unit boundary inside the step", step.Progress)
	}
	// resumed: the same step again; its tool is known to report, so the reply is exact at once
	if _, err := e.svc.ResumeJob(ctx, "early"); err != nil {
		t.Fatal(err)
	}
	var second *service.PauseResult
	e.run(func() bool { return second != nil && e.is("early", domain.JobPaused)() }, func() {
		res, err := e.svc.PauseJob(ctx, "early", "", "")
		if err != nil {
			t.Error(err)
		}
		second = res
	})
	if second == nil || second.Wait != "unit" {
		t.Errorf("reply for a step with a progress history: %+v", second)
	}
	// a tool that never reports: the same honest reply, and the pause comes when the step ends
	e.submit(`{"id":"silent","owner":"tester","steps":[{"tool":"fake","args":["exp1","--spans","3","--sleep","0.3"]},{"tool":"fake","args":["exp1"]}]}`)
	if _, err := e.svc.Cancel(ctx, "early"); err != nil {
		t.Fatal(err)
	}
	var third *service.PauseResult
	e.run(e.is("silent", domain.JobPaused), func() {
		third, _ = e.svc.PauseJob(ctx, "silent", "", "")
	})
	if third == nil || third.Wait != "unit-or-step" {
		t.Errorf("reply for a tool that reports nothing: %+v", third)
	}
	eq(t, "the silent step ran to its end", e.job("silent").Run.Steps[0].Outcome, domain.OutcomeOK)
}

// A job that waits for its turn to resume is reprioritised and moved like a pending one;
// a paused job that was not asked to resume is not.
func TestResumingJobIsReorderedLikeAPendingOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("y", ram16, 0, "--spans", "20", "--sleep", "0.2", "--progress", "yes")
	e.run(e.is("y", domain.JobPaused), func() {
		e.stepWith("y", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		if _, err := e.svc.PauseJob(ctx, "y", "", domain.ServerYield); err != nil {
			t.Error(err)
		}
	})
	e.add("a", ram16, 0)
	e.add("b", ram16, 0)
	if _, err := e.svc.Reprioritize(ctx, "y", 5); !errors.Is(err, domain.ErrNotPending) {
		t.Errorf("a paused job that does not resume was reprioritised: %v", err)
	}
	if _, err := e.svc.Move(ctx, "y", domain.MoveBottom, ""); !errors.Is(err, domain.ErrNotPending) {
		t.Errorf("a paused job that does not resume was moved: %v", err)
	}
	if _, err := e.svc.ResumeJob(ctx, "y"); err != nil {
		t.Fatal(err)
	}
	ids := func() string {
		order, err := e.svc.Order(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, en := range order {
			out = append(out, en.ID)
		}
		return strings.Join(out, " ")
	}
	eq(t, "at first", ids(), "y a b")
	if q, _ := e.svc.Queue(ctx); q.Resuming != 1 || q.Counts["pending"] != 2 {
		t.Errorf("counts: %d resuming, %d pending", q.Resuming, q.Counts["pending"])
	}
	if _, err := e.svc.Move(ctx, "y", domain.MoveBottom, ""); err != nil {
		t.Fatal(err)
	}
	eq(t, "moved to the bottom", ids(), "a b y")
	if _, err := e.svc.Move(ctx, "b", domain.MoveAfter, "y"); err != nil {
		t.Fatal(err)
	}
	eq(t, "a pending job moved behind it", ids(), "a y b")
	if j, err := e.svc.Reprioritize(ctx, "y", -3); err != nil || j.Priority != -3 || j.State != domain.JobPaused {
		t.Fatalf("reprioritize: %+v %v", j, err)
	}
	eq(t, "behind new work", ids(), "a b y")
	if _, err := e.svc.Reprioritize(ctx, "y", 7); err != nil {
		t.Fatal(err)
	}
	eq(t, "ahead of it", ids(), "y a b")
	e.runAll()
	y, a := e.job("y"), e.job("a")
	eq(t, "y", y.State, domain.JobDone)
	eq(t, "its priority", y.Priority, 7)
	eq(t, "resumes", y.Run.Steps[0].Resumes, 1)
	if !y.FinishedAt.Before(*a.StartedAt) {
		t.Error("the resuming job did not run where it was put")
	}
}
