package service_test

import (
	"strings"
	"testing"

	"nexus/internal/domain"
)

// An engine that cannot reach its worker logs it and serves alone: with a worker attach check the
// job fails with worker_not_attached, the line is in the error detail, no step ran, and the lease
// is released.
func TestWorkerNotAttachedFailsTheStart(t *testing.T) {
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{LogNotMatches: "Failed to connect", LogMatches: "RPC[0-9]+"}
	p.head.build()
	p.head.write("engine_log", "load_backend: loaded RPC backend\nFailed to connect to 127.0.0.1:50052\nserver is listening\n")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobFailed)
	j := p.head.job("hj")
	eq(t, "error", j.Error, domain.CodeWorkerNotAttached)
	if !strings.Contains(j.Run.ErrorDetail, "Failed to connect to 127.0.0.1:50052") {
		t.Errorf("the detail does not carry the log line: %q", j.Run.ErrorDetail)
	}
	eq(t, "no step ran", outcomes(j), "")
	waitFor(t, "the lease to be released", func() bool { return p.leaseOf("hj").State.Terminal() })
	stopH()
	stopP()
	p.head.engineGone()
}

// The engine's log says it added the worker: the job runs and passes.
func TestWorkerAttachedPasses(t *testing.T) {
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{LogNotMatches: "Failed to connect", LogMatches: "RPC[0-9]+"}
	p.head.build()
	p.head.write("engine_log", "using device RPC0 (127.0.0.1:50052)\nserver is listening\n")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobDone)
}

// The positive line never comes: the start fails when within_s is over.
func TestWorkerAttachedWithinTimesOut(t *testing.T) {
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{LogMatches: "RPC[0-9]+", WithinS: 1}
	p.head.build()
	p.head.write("engine_log", "server is listening\n")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobFailed)
	j := p.head.job("hj")
	eq(t, "error", j.Error, domain.CodeWorkerNotAttached)
	if !strings.Contains(j.Run.ErrorDetail, "RPC[0-9]+") {
		t.Errorf("detail %q", j.Run.ErrorDetail)
	}
}
