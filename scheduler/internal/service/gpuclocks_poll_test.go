package service_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// stubGPU is a GPU port that shows what a test scripts. Before the first write the device is
// automatic; after Apply, show(n) is what the n-th read since then returns (n from 1); after
// Restore the device shows the baseline (automatic) again.
type stubGPU struct {
	mu         sync.Mutex
	applyErr   error
	restoreErr error
	show       func(n int) domain.GPUClockState
	phase      int // 0 before a write, 1 applied, 2 restored
	reads      int // reads since the apply
}

var stubAuto = domain.GPUClockState{Level: "auto", Clocks: map[string]int{"sclk": 600, "mclk": 400, "fclk": 400, "socclk": 600}}

func (s *stubGPU) Describe(context.Context) (domain.GPUDevice, error) {
	doms := make([]domain.GPUDomain, len(gpuLevels))
	for i, d := range gpuLevels {
		doms[i] = d
		doms[i].Settable = true
	}
	return domain.GPUDevice{ID: "stub", Domains: doms, Levels: []string{"auto", "manual", "high", "low"}, PinLevel: "manual"}, nil
}

func (s *stubGPU) Read(context.Context) (domain.GPUClockState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase == 1 {
		s.reads++
		return s.show(s.reads), nil
	}
	return stubAuto, nil
}

func (s *stubGPU) Apply(context.Context, domain.GPUClockSetting) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase, s.reads = 1, 0
	return s.applyErr
}

func (s *stubGPU) Restore(context.Context, domain.GPUClockState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase = 2
	return s.restoreErr
}

func (s *stubGPU) readsSinceApply() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func stubEnv(t *testing.T, s *stubGPU) *env {
	t.Helper()
	e := newEnv(t)
	e.cfg.Policy.GPUClocks = true
	e.cfg.GPUSettle = 0
	e.cfg.GPUSample = 20 * time.Millisecond
	e.cfg.GPUPoll = 10 * time.Millisecond
	e.cfg.GPUVerify = 300 * time.Millisecond
	e.gpu = s
	e.build()
	return e
}

func showFclk(mhz func(n int) int) func(int) domain.GPUClockState {
	return func(n int) domain.GPUClockState {
		return domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 600, "mclk": 400, "fclk": mhz(n), "socclk": 600}}
	}
}

// Applying "auto": the write reports a failure (the helper exits non-zero on a clock the driver
// refuses) but the device shows the automatic level. The read-back decides, as it does for a
// restore: the step runs, with a warning.
func TestGPUApplyAutoWithFailedWriteButAutoReadBackSucceeds(t *testing.T) {
	t.Parallel()
	s := &stubGPU{applyErr: errors.New("the helper refused or failed: exit 3"), show: func(int) domain.GPUClockState { return stubAuto }}
	e := stubEnv(t, s)
	e.submit(e.gdoc("au", "", gs{gpu: `"auto"`}))
	e.runAll()
	j := e.job("au")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "ok")
	eq(t, "halted", e.halted(), "")
	if !strings.Contains(e.logs.String(), "the apply counts as done") {
		t.Errorf("no warning in the log:\n%s", e.logs.String())
	}
}

// The same failed write, and the device does not show the automatic level (nor the baseline):
// the step does not run and fails with gpu_clocks_apply.
func TestGPUApplyAutoWithFailedWriteAndOtherReadBackFails(t *testing.T) {
	t.Parallel()
	s := &stubGPU{applyErr: errors.New("the helper refused or failed: exit 3"),
		show: func(int) domain.GPUClockState { return domain.GPUClockState{Level: "high", Clocks: stubAuto.Clocks} }}
	e := stubEnv(t, s)
	e.submit(e.gdoc("au", "", gs{gpu: `"auto"`}))
	e.runAll()
	j := e.job("au")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "step error", j.Run.Steps[0].Error, domain.CodeGPUApply)
	eq(t, "halted", e.halted(), "")
}

// Pinned clocks that reach their target only on the third read-back: the polling waits for it.
func TestGPUPinnedClocksReachingTheTargetOnTheThirdReadSucceed(t *testing.T) {
	t.Parallel()
	s := &stubGPU{show: showFclk(func(n int) int {
		if n >= 3 {
			return 1600
		}
		return 1000
	})}
	e := stubEnv(t, s)
	e.submit(e.gdoc("ramp", "", gs{gpu: fclkPin}))
	e.runAll()
	j := e.job("ramp")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "ok")
	if s.readsSinceApply() < 3 {
		t.Errorf("the read-back stopped after %d reads", s.readsSinceApply())
	}
}

// Pinned clocks that never reach the target within verify_seconds: gpu_clocks_mismatch, and the
// message names the last reading.
func TestGPUPinnedClocksNeverReachingTheTargetMismatch(t *testing.T) {
	t.Parallel()
	s := &stubGPU{show: showFclk(func(n int) int {
		if n > 3 {
			return 1850
		}
		return 1000
	})}
	e := stubEnv(t, s)
	e.submit(e.gdoc("never", "", gs{gpu: fclkPin}))
	e.runAll()
	j := e.job("never")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "step error", j.Run.Steps[0].Error, domain.CodeGPUMismatch)
	if !strings.Contains(e.logs.String(), "fclk runs at 1850 MHz, outside the clocks asked for ([1600])") {
		t.Errorf("the last reading is not named:\n%s", e.logs.String())
	}
	if s.readsSinceApply() < 5 {
		t.Errorf("only %d reads: it did not poll", s.readsSinceApply())
	}
}

// A job cancelled while the read-back polls stops at once, not at the end of verify_seconds.
func TestGPUCancelDuringReadBackPollingReturnsPromptly(t *testing.T) {
	t.Parallel()
	s := &stubGPU{show: showFclk(func(int) int { return 1000 })}
	e := stubEnv(t, s)
	e.cfg.GPUVerify = 30 * time.Second
	e.build()
	e.submit(e.gdoc("cp", "", gs{gpu: fclkPin}))
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	defer func() { stop(); <-done }()
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out: %s\n%s", what, e.logs.String())
			}
		}
	}
	waitFor("the read-back to poll", func() bool { return s.readsSinceApply() >= 3 })
	start := time.Now()
	if _, err := e.svc.Cancel(context.Background(), "cp"); err != nil {
		t.Fatal(err)
	}
	waitFor("the queue to empty", e.queueEmpty)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the cancel took %v", took)
	}
	eq(t, "state", e.job("cp").State, domain.JobCancelled)
	eq(t, "halted", e.halted(), "")
}
