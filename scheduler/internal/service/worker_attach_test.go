package service_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// connects plays the worker seeing the head's engine connect: once the head's engine started, a line
// is added to the worker's log (the peripheral's engine log).
func (p *pair) connects(line string) {
	go func() {
		for i := 0; i < 400; i++ {
			if p.head.engineCount("start") > 0 {
				p.periph.write("engine_log", p.periph.read("engine_log")+line+"\n")
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()
}

const attachWorkerLine = "Accepted client connection"

// An engine that cannot reach its worker logs it and serves alone: with a worker attach check the
// job fails with worker_not_attached, the line is in the error detail, no step ran, and the lease
// is released.
func TestWorkerNotAttachedFailsTheStart(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{HeadLogNotMatches: "Failed to connect", WorkerLogMatches: attachWorkerLine}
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

// The head's log is clean and the worker logs a connection after the engine started: the job runs.
func TestWorkerAttachedPasses(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{HeadLogNotMatches: "Failed to connect", WorkerLogMatches: attachWorkerLine, WithinS: 5}
	p.head.build()
	p.head.write("engine_log", "server is listening\n")
	p.periph.write("engine_log", attachWorkerLine+"\n") // an old connection (before this start) does not count
	p.connects(attachWorkerLine)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobDone)
}

// The worker never sees a connection after the start: the check fails when within_s is over.
func TestWorkerAttachedWithinTimesOut(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{WorkerLogMatches: attachWorkerLine, WithinS: 1}
	p.head.build()
	p.head.write("engine_log", "server is listening\n")
	p.periph.write("engine_log", attachWorkerLine+"\n")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	// Wait for the job to end, not for it to fail: a job that wrongly passed the check runs its
	// steps and ends done, and the test says so then instead of waiting for a failure that never comes.
	waitFor(t, "the head job to end", func() bool { return p.head.job("hj").State.Terminal() })
	j := p.head.job("hj")
	if j.State != domain.JobFailed {
		t.Fatalf("the job is %v, want failed\n%s", j.State, p.logs())
	}
	eq(t, "error", j.Error, domain.CodeWorkerNotAttached)
	if !strings.Contains(j.Run.ErrorDetail, attachWorkerLine) {
		t.Errorf("detail %q", j.Run.ErrorDetail)
	}
}

// The worker's log cannot be read at first when the engine is about to start: the baseline is read
// again, so the connection logged before this start still does not count and the check fails.
func TestWorkerAttachBaselineIsReadAgain(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Attached = &domain.AttachCheck{WorkerLogMatches: attachWorkerLine, WithinS: 1}
	p.head.build()
	p.head.write("engine_log", "server is listening\n")
	p.periph.write("engine_log", attachWorkerLine+"\n")
	p.line.journalFails.Store(3)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	waitFor(t, "the head job to end", func() bool { return p.head.job("hj").State.Terminal() })
	j := p.head.job("hj")
	if j.State != domain.JobFailed {
		t.Fatalf("the job is %v, want failed\n%s", j.State, p.logs())
	}
	eq(t, "error", j.Error, domain.CodeWorkerNotAttached)
	if n := p.line.journalFails.Load(); n >= 0 {
		t.Errorf("the failing reads were not all used: %d left", n)
	}
}
