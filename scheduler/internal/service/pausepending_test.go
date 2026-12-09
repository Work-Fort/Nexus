package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// While a graceful pause waits for the unit in flight, the job and the queue state say since
// when, which step and unit it waits for, and since when that unit runs; all of it is gone
// once the job is paused.
func TestPendingPauseShowsWhatItWaitsFor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("pp", ram16, 5, "--spans", "12", "--sleep", "0.5", "--progress", "yes")
	var seen *domain.PausePending
	var queued *domain.PausePending
	asked := time.Now()
	e.run(e.is("pp", domain.JobPaused), func() {
		e.stepWith("pp", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 3 })
		if d, err := e.svc.Get(ctx, "pp"); err != nil || d.PausePending != nil {
			t.Errorf("a pause pending before any was asked for: %+v %v", d.PausePending, err)
		}
		asked = time.Now()
		if _, err := e.svc.PauseJob(ctx, "pp", "", domain.ServerYield); err != nil {
			t.Error(err)
			return
		}
		for i := 0; i < 40 && (seen == nil || queued == nil); i++ {
			if d, err := e.svc.Get(ctx, "pp"); err == nil && d.PausePending != nil {
				seen = d.PausePending
			}
			if q, err := e.svc.Queue(ctx); err == nil && q.PausePending != nil {
				queued = q.PausePending
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	if seen == nil || queued == nil {
		t.Fatalf("no pending pause seen: job %+v queue %+v", seen, queued)
	}
	eq(t, "mode", seen.Mode, domain.PauseGraceful)
	eq(t, "server", seen.Server, domain.ServerYield)
	eq(t, "wait", seen.Wait, domain.PauseWaitUnit)
	eq(t, "queue wait", queued.Wait, domain.PauseWaitUnit)
	if seen.Step == "" || seen.Total != 12 || seen.Done < 3 || seen.Unit == "" {
		t.Errorf("the step and its progress: %+v", seen)
	}
	if seen.PauseRequestedAt.Before(asked.Add(-time.Second)) || seen.PauseRequestedAt.After(time.Now()) {
		t.Errorf("requested at %v, asked at %v", seen.PauseRequestedAt, asked)
	}
	if seen.CurrentTaskStartedAt == nil || seen.CurrentTaskStartedAt.After(time.Now()) || seen.CurrentTaskStartedAt.Before(asked.Add(-10*time.Second)) {
		t.Errorf("the unit in flight started at %v", seen.CurrentTaskStartedAt)
	}
	if seen.TaskSecondsEstimate == nil || *seen.TaskSecondsEstimate < 0.2 || *seen.TaskSecondsEstimate > 5 {
		t.Errorf("unit estimate: %v", seen.TaskSecondsEstimate)
	}
	if d, err := e.svc.Get(ctx, "pp"); err != nil || d.State != domain.JobPaused || d.PausePending != nil {
		t.Errorf("after the pause landed: %v %+v", err, d)
	}
	if q, err := e.svc.Queue(ctx); err != nil || q.PausePending != nil {
		t.Errorf("queue state after the pause landed: %+v %v", q.PausePending, err)
	}
}

// A tool that reports no progress is waited for to the end of its step: the step is the task.
// A pause that is taken back leaves nothing pending.
func TestPendingPauseOfAStepWithoutProgressAndWithdrawn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("np", ram16, 5, "--spans", "6", "--sleep", "0.4")
	var seen, after *domain.PausePending
	e.run(e.is("np", domain.JobDone), func() {
		e.stepWith("np", func(domain.StepResult) bool { return true })
		if _, err := e.svc.PauseJob(ctx, "np", "", ""); err != nil {
			t.Error(err)
			return
		}
		d, err := e.svc.Get(ctx, "np")
		if err != nil {
			t.Error(err)
			return
		}
		seen = d.PausePending
		if _, err := e.svc.ResumeJob(ctx, "np"); err != nil {
			t.Error(err)
		}
		if d, err = e.svc.Get(ctx, "np"); err == nil {
			after = d.PausePending
		}
	})
	if seen == nil {
		t.Fatal("no pending pause")
	}
	eq(t, "wait", seen.Wait, domain.PauseWaitStep)
	eq(t, "server", seen.Server, domain.ServerHold)
	if seen.CurrentTask == "" || seen.CurrentTask != seen.Step || seen.CurrentTaskStartedAt == nil || seen.Total != 0 || seen.TaskSecondsEstimate != nil {
		t.Errorf("the step is the task, with no estimate: %+v", seen)
	}
	if after != nil {
		t.Errorf("a withdrawn pause is still pending: %+v", after)
	}
}
