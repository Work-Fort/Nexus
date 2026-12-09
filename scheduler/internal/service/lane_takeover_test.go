package service_test

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// buildWithSteps makes a new service and runner over the same store, with the given step
// runner: a daemon start whose steps are those of a test.
func (e *env) buildWithSteps(steps domain.StepRunner) {
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: e.logs}, nil))
	e.svc, e.runner = service.New(e.cfg, service.Deps{Store: e.store, Machine: e.mach, GPU: e.gpu, Server: gufo.New(e.cfg.Policy.ServerBaseURL, "/health"),
		Notifier: e.note, Steps: steps, Spans: results.Reader{}, Log: log})
}

// persistHeld stores a main job whose one step an earlier daemon left running: the step has
// a process id and a status file, and nothing else is changed on the machine. progress and
// stalled are what the record says about the step's progress and stall. It returns the
// step's output directory.
func (e *env) persistHeld(id string, progress *domain.StepProgress, stalled *time.Time) string {
	e.t.Helper()
	ctx := context.Background()
	spec, err := domain.ParseJob([]byte(e.doc(id, base, 5, "fake", "--spans", "1")), e.cfg.Policy)
	if err != nil {
		e.t.Fatal(err)
	}
	j := &domain.Job{ID: id, Owner: "tester", Attempt: 1, State: domain.JobPending, ServerKey: spec.Server.Key(), Spec: *spec}
	if err := e.store.CreateJob(ctx, j); err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.SetJobState(ctx, id, domain.JobRunning); err != nil {
		e.t.Fatal(err)
	}
	name := domain.StepName(0, spec.Steps[0])
	dir := filepath.Join(e.cfg.ResultsRoot, id)
	started := time.Now().UTC().Add(-time.Minute)
	j.State, j.StartedAt = domain.JobRunning, &started
	j.Run = domain.RunRecord{Results: dir, Steps: []domain.StepResult{{Name: name, Tool: "fake", Outcome: domain.OutcomeRunning, PID: 4242,
		StatusFile: "status.json", Out: filepath.Join(dir, name), Log: filepath.Join(dir, name+".log"), StartedAt: &started,
		Progress: progress, StalledSince: stalled}}}
	if err := e.store.UpdateJob(ctx, j); err != nil {
		e.t.Fatal(err)
	}
	return j.Run.Steps[0].Out
}

// startDaemon runs the runner in the background; the function it returns stops it and waits.
func (e *env) startDaemon() func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	return func() {
		cancel()
		<-done
	}
}

// await waits until ok holds; on a timeout it stops the runner with stop and fails the test.
func (e *env) await(what string, ok func() bool, stop func()) {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			stop()
			e.t.Fatalf("timed out: %s\n%s", what, e.logs.String())
		}
	}
}

// A background job submitted after the daemon took over a running main step starts while
// that step is still held: the lane does not wait for the main job to end.
func TestBackgroundJobStartsAfterAMainStepIsTakenOver(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.persistHeld("held", nil, nil)
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the main step to be taken over", func() bool { return e.job("held").Run.Steps[0].Attached == 1 }, stop)
	e.submit(e.bg("b1", 0, "--spans", "2"))
	e.await("the background job to finish while the main step is held", func() bool { return e.job("b1").State == domain.JobDone }, stop)
	eq(t, "main job still running", e.job("held").State, domain.JobRunning)
	close(proc.done) // the held step ends
	e.await("the main job to finish", func() bool { return e.job("held").State == domain.JobDone }, stop)
	stop()
	eq(t, "background steps", outcomes(e.job("b1")), domain.OutcomeOK)
}

// A background job submitted while a fresh main step runs starts beside it.
func TestBackgroundJobSubmittedDuringAFreshMainStepStarts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("m1", ram16, 5, "--spans", "6", "--sleep", "0.5")
	done := func() bool {
		j, err := e.store.GetJob(context.Background(), "b1")
		return err == nil && j.State == domain.JobDone
	}
	e.run(done, func() { e.submit(e.bg("b1", 0, "--spans", "2")) })
	eq(t, "background steps", outcomes(e.job("b1")), domain.OutcomeOK)
	if e.job("m1").State == domain.JobDone {
		t.Error("the main job had finished: the background job did not start beside it")
	}
}

// A background job submitted to an idle main lane starts within a few seconds: the submit
// wakes the lane.
func TestBackgroundJobSubmittedToAnIdleMainLaneStarts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	stop := e.startDaemon()
	time.Sleep(200 * time.Millisecond) // the queue is empty and the runner is idle
	e.submit(e.bg("b1", 0, "--spans", "2"))
	e.await("the background job to finish", func() bool { return e.job("b1").State == domain.JobDone }, stop)
	stop()
	b1 := e.job("b1")
	if b1.StartedAt == nil || b1.StartedAt.Sub(b1.SubmittedAt) > 5*time.Second {
		t.Errorf("started %v after the submit", b1.StartedAt)
	}
}

// limits.background_slots is 1: the second background job waits for the first, and starts
// when it ends; at no time do two run.
func TestBackgroundSlotOneRunsOneAtATime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Policy.BackgroundSlots = 1
	e.build()
	e.submit(e.bg("b1", 0, "--spans", "3", "--sleep", "0.3"))
	e.submit(e.bg("b2", 0, "--spans", "3", "--sleep", "0.3"))
	most := 0
	e.run(func() bool {
		if q, err := e.svc.Queue(ctx); err == nil && len(q.Background) > most {
			most = len(q.Background)
		}
		return e.job("b1").State == domain.JobDone && e.job("b2").State == domain.JobDone
	}, nil)
	eq(t, "most background jobs at once", most, 1)
	b1, b2 := e.job("b1"), e.job("b2")
	if b1.FinishedAt == nil || b2.StartedAt == nil || b2.StartedAt.Before(*b1.FinishedAt) {
		t.Errorf("b2 started at %v before b1 finished at %v", b2.StartedAt, b1.FinishedAt)
	}
}
