package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The head's engine ignores SIGTERM and takes seconds to stop: the lease is released as soon as the
// job's work ends, so that the peripheral's worker comes down meanwhile, not after the engine.
func TestLeaseReleasedBeforeTheSlowEngineStop(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "40", "--sleep", "0.3")
	waitFor(t, "the step to run", func() bool { return p.head.job("hj").State == domain.JobRunning && p.head.stepRunning() })
	p.head.write("engine_stop_delay_ms", "6000")
	if _, err := p.head.svc.Cancel(context.Background(), "hj"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the lease to end", func() bool { return p.leaseOf("hj").State.Terminal() })
	if !p.head.engineActive() {
		t.Errorf("the head's engine was already down when the lease ended; the lease should not wait for it\n%s", p.logs())
	}
	p.head.waitState("hj", domain.JobCancelled)
}

// The head records the end of the lease (the state and the log line) while its own engine is
// still stopping, whichever way the job ends: the record does not wait for the engine.
func TestHeadRecordsTheLeaseEndBeforeItsEngineStops(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"finish", "cancel"} {
		t.Run(how, func(t *testing.T) {
			p := newPair(t)
			stopP, stopH := p.periph.startRunner(), p.head.startRunner()
			defer stopP()
			defer stopH()
			spans, want := "40", domain.JobCancelled
			if how == "finish" {
				spans, want = "4", domain.JobDone
			}
			p.head.write("engine_stop_delay_ms", "8000")
			p.headJob("hj", headOK, "--spans", spans, "--sleep", "0.3")
			waitFor(t, "the step to run", func() bool { return p.head.job("hj").State == domain.JobRunning && p.head.stepRunning() })
			if how == "cancel" {
				if _, err := p.head.svc.Cancel(context.Background(), "hj"); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, "the head to record the lease's end", func() bool {
				w := p.worker("hj")
				return w != nil && w.State == domain.WorkerReleased && w.Final != nil && strings.Contains(p.head.logs.String(), "a job's lease ended")
			})
			if !p.head.engineActive() {
				t.Errorf("the head's engine was already down when the lease end was recorded; it should not wait for the stop\n%s", p.logs())
			}
			p.head.waitState("hj", want)
		})
	}
}
