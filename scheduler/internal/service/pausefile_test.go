package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func (e *env) multi(id string, extra ...string) {
	e.t.Helper()
	e.submit(e.doc(id, `"baseline"`, 0, "multi", extra...))
}

func (e *env) requestFile(id string) string {
	return filepath.Join(e.job(id).Run.Steps[0].Out, domain.PauseRequestFile)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// spanHold holds a fake tool inside span n (past its --honour-pause check) until released, so a
// test acts while that span is deterministically in flight. args go to the tool; held waits
// (inside a run hook) until the tool sits in the span; release lets it finish the span.
type spanHold struct {
	e    *env
	path string
}

func (e *env) holdInSpan(n int) (*spanHold, []string) {
	e.t.Helper()
	h := &spanHold{e: e, path: filepath.Join(e.t.TempDir(), "hold-in-span")}
	if err := os.WriteFile(h.path, nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(h.release)
	return h, []string{"--hold-in-span", h.path, "--hold-span", strconv.Itoa(n)}
}

func (h *spanHold) held() {
	h.e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if exists(h.path + ".held") {
			return
		}
	}
	h.e.t.Error("the tool never reached the held span")
}

func (h *spanHold) release() { _ = os.Remove(h.path) }

// A tool that pauses by file is asked, not signalled: it finishes what runs, exits 75, and
// that is a clean pause.
func TestPauseByFileHonoured(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	// the tool sits inside its third span (past the request check) while the pause is asked and
	// checked, so it finishes exactly that span and exits 75 before the fourth
	hold, holdArgs := e.holdInSpan(2)
	e.multi("m1", append([]string{"--spans", "30", "--sleep", "0.25", "--progress", "yes", "--honour-pause"}, holdArgs...)...)
	var asked time.Time
	e.run(e.is("m1", domain.JobPaused), func() {
		hold.held()
		e.stepWith("m1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		asked = time.Now()
		res, err := e.svc.PauseJob(ctx, "m1", "", "")
		if err != nil || res.Wait != "tasks" || res.LosesUnit || res.RestartsStep {
			t.Errorf("pause: %+v %v", res, err)
		}
		e.stepWith("m1", func(s domain.StepResult) bool { return s.PauseAsked != nil })
		raw, err := os.ReadFile(e.requestFile("m1"))
		var body map[string]string
		if err != nil || json.Unmarshal(raw, &body) != nil || body["reason"] != "pause-job" {
			t.Errorf("the request file: %q %v", raw, err)
		} else if at, err := time.Parse(time.RFC3339, body["at"]); err != nil || at.Location() != time.UTC || time.Since(at) > time.Minute {
			t.Errorf("the request file's time: %q", body["at"])
		}
		q, _ := e.svc.Queue(ctx)
		if q.Pausing != "tasks" || q.PausingSince == nil || q.PausingLimitSeconds != 2 {
			t.Errorf("queue state while waiting: %q since %v limit %d", q.Pausing, q.PausingSince, q.PausingLimitSeconds)
		}
		hold.release()
	})
	m1 := e.job("m1")
	step := m1.Run.Steps[0]
	eq(t, "outcome", step.Outcome, domain.OutcomePaused)
	eq(t, "forced", step.PauseForced, false)
	if step.Exit == nil || *step.Exit != domain.PausedExit {
		t.Errorf("exit %v, want the tool's own 75", step.Exit)
	}
	if time.Since(asked) > 1900*time.Millisecond {
		t.Errorf("the pause took %v: the tool exits by itself, well inside the limit", time.Since(asked))
	}
	done := len(spanFiles(m1, 0))
	if done != 3 || step.Progress == nil || step.Progress.Done != done {
		t.Errorf("%d spans and progress %+v at the pause", done, step.Progress)
	}
	eq(t, "failed steps counted", strings.Contains(strings.Join(e.note.titles(), "|"), "failed"), false)

	// resume: the stale request is removed before the step starts, and the step goes on
	if !exists(e.requestFile("m1")) {
		t.Error("the request file is gone before the resume")
	}
	if _, err := e.svc.ResumeJob(ctx, "m1"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("m1", domain.JobDone), nil)
	m1 = e.job("m1")
	eq(t, "state", m1.State, domain.JobDone)
	eq(t, "spans", len(spanFiles(m1, 0)), 30)
	eq(t, "resumes", m1.Run.Steps[0].Resumes, 1)
	eq(t, "the request file after the resume", exists(e.requestFile("m1")), false)
	eq(t, "asked, after the resume", m1.Run.Steps[0].PauseAsked == nil, true)
}

// A tool that ignores the file: past its pause_wait the step is stopped by signal, and the
// record says the pause was forced.
func TestPauseByFileForced(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.multi("m2", "--spans", "60", "--sleep", "0.25", "--progress", "yes")
	var asked time.Time
	e.run(e.is("m2", domain.JobPaused), func() {
		e.stepWith("m2", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		asked = time.Now()
		if _, err := e.svc.PauseJob(ctx, "m2", "", ""); err != nil {
			t.Error(err)
		}
	})
	step := e.job("m2").Run.Steps[0]
	eq(t, "outcome", step.Outcome, domain.OutcomePaused)
	eq(t, "forced", step.PauseForced, true)
	if waited := time.Since(asked); waited < 1900*time.Millisecond || waited > 8*time.Second {
		t.Errorf("stopped after %v, want the 2 s limit", waited)
	}
	if !strings.Contains(e.logs.String(), "did not exit within its pause_wait") {
		t.Error("the log does not say that the pause was forced")
	}
	if _, err := e.svc.ResumeJob(ctx, "m2"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("m2", domain.JobDone), nil)
	eq(t, "state", e.job("m2").State, domain.JobDone)
	eq(t, "spans", len(spanFiles(e.job("m2"), 0)), 60)
}

// A pause that is taken back removes the request file; "now" never writes one; and exit 75
// without a request is a failure like any other.
func TestPauseByFileWithdrawnNowAndPlainExit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.multi("m3", "--spans", "14", "--sleep", "0.25", "--progress", "yes")
	e.run(e.is("m3", domain.JobDone), func() {
		e.stepWith("m3", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		if _, err := e.svc.PauseJob(ctx, "m3", "", ""); err != nil {
			t.Error(err)
		}
		e.stepWith("m3", func(s domain.StepResult) bool { return s.PauseAsked != nil })
		if !exists(e.requestFile("m3")) {
			t.Error("no request file")
		}
		res, err := e.svc.ResumeJob(ctx, "m3")
		if err != nil || !res.Withdrawn {
			t.Errorf("withdraw: %+v %v", res, err)
		}
		for end := time.Now().Add(5 * time.Second); exists(e.requestFile("m3")) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		}
		if exists(e.requestFile("m3")) {
			t.Error("the request file stayed after the pause was taken back")
		}
		if q, _ := e.svc.Queue(ctx); q.Pausing != "" || q.PausingSince != nil {
			t.Errorf("still pausing: %q", q.Pausing)
		}
	})
	m3 := e.job("m3")
	eq(t, "resumes", m3.Run.Steps[0].Resumes, 0)
	eq(t, "forced", m3.Run.Steps[0].PauseForced, false)
	eq(t, "asked", m3.Run.Steps[0].PauseAsked == nil, true)

	e.multi("m4", "--spans", "40", "--sleep", "0.25", "--progress", "yes", "--honour-pause")
	e.run(e.is("m4", domain.JobPaused), func() {
		e.stepWith("m4", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		if res, err := e.svc.PauseJob(ctx, "m4", domain.PauseNow, ""); err != nil || !res.LosesUnit {
			t.Errorf("pause now: %+v %v", res, err)
		}
	})
	eq(t, "a request file for a pause now", exists(e.requestFile("m4")), false)
	eq(t, "asked", e.job("m4").Run.Steps[0].PauseAsked == nil, true)
	if _, err := e.svc.Cancel(ctx, "m4"); err != nil {
		t.Fatal(err)
	}

	e.multi("m5", "--exit", "75")
	e.runAll()
	eq(t, "exit 75 without a request", e.job("m5").State, domain.JobFailed)
}

// "Now" during the wait stops the step at once; and a tool that ends with 0 after a
// request has completed its step: the pause then happens between the steps.
func TestPauseByFileNowDuringTheWaitAndExitZero(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Policy.Tools["multi"] = func() domain.Tool { t := e.cfg.Policy.Tools["multi"]; t.PauseWaitSeconds = 4 * 3600; return t }()
	e.build()
	e.multi("n1", "--spans", "60", "--sleep", "0.25", "--progress", "yes")
	var asked time.Time
	e.run(e.is("n1", domain.JobPaused), func() {
		e.stepWith("n1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		if _, err := e.svc.PauseJob(ctx, "n1", "", ""); err != nil {
			t.Error(err)
		}
		e.stepWith("n1", func(s domain.StepResult) bool { return s.PauseAsked != nil })
		if q, _ := e.svc.Queue(ctx); q.PausingLimitSeconds != 4*3600 {
			t.Errorf("the limit shown: %d", q.PausingLimitSeconds)
		}
		asked = time.Now()
		if res, err := e.svc.PauseJob(ctx, "n1", domain.PauseNow, ""); err != nil || !res.LosesUnit {
			t.Errorf("pause now during the wait: %+v %v", res, err)
		}
	})
	if waited := time.Since(asked); waited > 5*time.Second {
		t.Errorf("a pause now took %v during the wait", waited)
	}
	n1 := e.job("n1")
	eq(t, "outcome", n1.Run.Steps[0].Outcome, domain.OutcomePaused)
	eq(t, "mode", n1.Run.Pause != nil && n1.Run.Pause.Mode == domain.PauseNow, true)
	if _, err := e.svc.Cancel(ctx, "n1"); err != nil {
		t.Fatal(err)
	}

	// two steps; the first ends by itself (exit 0) while a request waits: the step is
	// complete, and the job pauses before the second
	// (held inside its last span until the request is in, so it cannot end before it)
	hold, holdArgs := e.holdInSpan(3)
	doc := fmt.Sprintf(`{"id":"n2","owner":"tester","steps":[{"tool":"multi","args":["exp1","--spans","4","--sleep","0.3","--progress","yes","--hold-in-span",%q,"--hold-span",%q]},{"tool":"multi","args":["exp1","--spans","2"]}]}`, holdArgs[1], holdArgs[3])
	e.submit(doc)
	e.run(e.is("n2", domain.JobPaused), func() {
		hold.held()
		if _, err := e.svc.PauseJob(ctx, "n2", "", ""); err != nil {
			t.Error(err)
		}
		e.stepWith("n2", func(s domain.StepResult) bool { return s.PauseAsked != nil })
		hold.release()
	})
	n2 := e.job("n2")
	eq(t, "the first step", n2.Run.Steps[0].Outcome, domain.OutcomeOK)
	eq(t, "its spans", n2.Run.Steps[0].Spans, 4)
	eq(t, "forced", n2.Run.Steps[0].PauseForced, false)
	eq(t, "the second step", n2.Run.Steps[1].Outcome, "")
	if _, err := e.svc.ResumeJob(ctx, "n2"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("n2", domain.JobDone), nil)
	eq(t, "the second step after the resume", e.job("n2").Run.Steps[1].Outcome, domain.OutcomeOK)
	eq(t, "no request file is left for the second step", exists(filepath.Join(e.job("n2").Run.Steps[1].Out, domain.PauseRequestFile)), false)
}
