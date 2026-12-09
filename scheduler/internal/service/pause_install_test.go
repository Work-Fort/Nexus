package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// holdInstall keeps a job's install waiting while on is set (the fake machine waits in a unit
// write while the file hold.install is there).
func (e *env) holdInstall(on bool) {
	e.t.Helper()
	path := filepath.Join(e.fake, "hold.install")
	if on {
		e.write("hold.install", "")
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		e.t.Fatal(err)
	}
}

// startRunner runs the runner in the background. The function it returns stops it, and waits
// until the runner has returned (a pause that restores the baseline has then finished).
func (e *env) startRunner() func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	return func() {
		cancel()
		<-done
	}
}

// waitState polls until the job is in the state st.
func (e *env) waitState(id string, st domain.JobState) {
	e.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if e.job(id).State == st {
			return
		}
	}
	e.t.Fatalf("job %s is %v, want %v; runner log:\n%s", id, e.job(id).State, st, e.logs.String())
}

// A job is paused while it installs its server. The install is finished (not stopped), the job
// pauses before its first step, and with yield the baseline is put back. Resume runs the steps.
func TestPauseDuringInstallWithYield(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.holdInstall(true)
	e.add("pi", ram16, 5, "--spans", "2")
	stop := e.startRunner()
	defer stop()
	defer e.holdInstall(false) // a failed test must not leave the install held: stop waits for the runner
	e.waitState("pi", domain.JobInstalling)

	res, err := e.svc.PauseJob(ctx, "pi", "", domain.ServerYield)
	if err != nil {
		t.Fatalf("pause during install refused: %v", err)
	}
	eq(t, "wait", res.Wait, "install")
	eq(t, "step", res.Step, "")
	if !strings.Contains(res.Message, "paused during install") {
		t.Errorf("message %q does not say the job was paused during install", res.Message)
	}
	e.holdInstall(false)
	e.waitState("pi", domain.JobPaused)
	stop()

	j := e.job("pi")
	eq(t, "steps started", outcomes(j), "")
	if j.Run.Pause == nil {
		t.Fatal("no pause record")
	}
	eq(t, "pause server", j.Run.Pause.Server, domain.ServerYield)
	eq(t, "pause step", j.Run.Pause.Step, "")
	eq(t, "unit after the yield", e.unitSHA(), e.baseSHA)
	if q, err := e.svc.Queue(ctx); err != nil || q.HeldBy != "" {
		t.Errorf("a yielded job holds the lane: %q (%v)", q.HeldBy, err)
	}

	if _, err := e.svc.ResumeJob(ctx, "pi"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("pi", domain.JobDone), nil)
	j = e.job("pi")
	eq(t, "state after the resume", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
	e.assertBaseline() // the job is done: the queue is idle, so the baseline is back
}

// The same pause with hold: the install stays, the variant stays installed, and the main lane
// is held by the paused job.
func TestPauseDuringInstallWithHold(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.holdInstall(true)
	e.add("pi", ram16, 5, "--spans", "2")
	stop := e.startRunner()
	defer stop()
	defer e.holdInstall(false) // a failed test must not leave the install held: stop waits for the runner
	e.waitState("pi", domain.JobInstalling)

	res, err := e.svc.PauseJob(ctx, "pi", "", "")
	if err != nil {
		t.Fatalf("pause during install refused: %v", err)
	}
	eq(t, "server", res.Server, domain.ServerHold)
	if !strings.Contains(res.Message, "paused during install") {
		t.Errorf("message %q does not say the job was paused during install", res.Message)
	}
	e.holdInstall(false)
	e.waitState("pi", domain.JobPaused)
	stop()

	j := e.job("pi")
	eq(t, "steps started", outcomes(j), "")
	eq(t, "unit while held", e.unitSHA(), e.variantSHA(ram16))
	if q, err := e.svc.Queue(ctx); err != nil || q.HeldBy != "pi" {
		t.Errorf("held by %q (%v), want the paused job", q.HeldBy, err)
	}

	if _, err := e.svc.ResumeJob(ctx, "pi"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("pi", domain.JobDone), nil)
	j = e.job("pi")
	eq(t, "state after the resume", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
}

// A pending job is not installing, so a pause of it is still refused.
func TestPauseOfAPendingJobIsStillRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("pp", ram16, 5, "--spans", "2")
	if _, err := e.svc.PauseJob(context.Background(), "pp", "", ""); !errors.Is(err, domain.ErrNotRunning) {
		t.Errorf("pause of a pending job: %v, want ErrNotRunning", err)
	}
}

// A job the store shows as installing can be paused at once: the runner knows the job is its
// current one before the state is written, so a pause asked in the instant the state appears is
// not refused as not running.
func TestPauseAsSoonAsTheJobShowsInstalling(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.holdInstall(true)
	e.add("pi", ram16, 5, "--spans", "2")
	stop := e.startRunner()
	defer stop()
	defer e.holdInstall(false) // a failed test must not leave the install held: stop waits for the runner
	deadline := time.Now().Add(30 * time.Second)
	for e.job("pi").State != domain.JobInstalling { // no sleep: the pause comes in the same instant
		if time.Now().After(deadline) {
			t.Fatalf("pi never installs; runner log:\n%s", e.logs.String())
		}
	}
	if _, err := e.svc.PauseJob(ctx, "pi", "", ""); err != nil {
		t.Fatalf("pause of a job that shows installing: %v", err)
	}
	e.holdInstall(false)
	e.waitState("pi", domain.JobPaused)
}
