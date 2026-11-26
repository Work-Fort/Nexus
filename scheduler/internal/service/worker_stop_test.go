package service_test

import (
	"context"
	"testing"

	"nexus/internal/domain"
)

// The head's engine ignores SIGTERM and takes seconds to stop: the lease is released as soon as the
// job's work ends, so that the peripheral's worker comes down meanwhile, not after the engine.
func TestLeaseReleasedBeforeTheSlowEngineStop(t *testing.T) {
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
