// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// Pause and Resume make stopRuntime (and the runtimes built on it) a
// domain.Pauser. A paused task stays alive.
func (r *stopRuntime) Pause(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.containers[id] {
		return errors.New("no running task")
	}
	r.opOrder = append(r.opOrder, "pause")
	return nil
}

func (r *stopRuntime) Resume(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.containers[id] {
		return errors.New("no task")
	}
	r.opOrder = append(r.opOrder, "resume")
	return nil
}

func (r *stopRuntime) ops() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.opOrder...)
}

func wantInvalidState(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("%s: err = %v, want ErrInvalidState", what, err)
	}
}

func TestPauseResume(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})

	vm, err := e.svc.PauseVM(ctx, id)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if !vm.Paused || vm.State != domain.VMStateRunning || vm.Held {
		t.Fatalf("paused vm = %+v", vm)
	}
	if _, err := e.svc.PauseVM(ctx, id); err != nil {
		t.Fatalf("second pause: %v", err)
	}
	vm, err = e.svc.ResumeVM(ctx, id)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if vm.Paused || e.get(id).Paused {
		t.Fatalf("resumed vm still paused: %+v", vm)
	}
	ops := e.rt.ops()
	if n := len(ops); n < 2 || ops[n-2] != "pause" || ops[n-1] != "resume" {
		t.Fatalf("runtime ops = %v, want one pause then resume", ops)
	}
}

func TestPause_NotRunning(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.PauseVM(ctx, id)
	wantInvalidState(t, "pause stopped vm", err)
}

func TestInterrupt_PausesAndHolds(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways})

	vm, err := e.svc.InterruptVM(ctx, id)
	if err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	if !vm.Paused || !vm.Held || vm.State != domain.VMStateRunning {
		t.Fatalf("interrupted vm = %+v", vm)
	}
	_, err = e.svc.ResumeVM(ctx, id)
	wantInvalidState(t, "resume held vm", err)
	wantInvalidState(t, "start held vm", e.svc.StartVM(ctx, id))
	if !e.get(id).Paused {
		t.Fatal("refused resume thawed the vm")
	}

	// Both survive a daemon restart while the frozen task lives on.
	e.restart()
	if vm := e.get(id); !vm.Paused || !vm.Held || vm.State != domain.VMStateRunning {
		t.Fatalf("after daemon restart vm = %+v", vm)
	}

	if _, err := e.svc.ReleaseVM(ctx, id); err != nil {
		t.Fatalf("release: %v", err)
	}
	if vm := e.get(id); vm.Held || !vm.Paused {
		t.Fatalf("release must only end the hold: %+v", vm)
	}
	if _, err := e.svc.ResumeVM(ctx, id); err != nil {
		t.Fatalf("resume after release: %v", err)
	}
	if vm := e.get(id); vm.Paused || vm.State != domain.VMStateRunning {
		t.Fatalf("vm = %+v", vm)
	}
}

func TestInterrupt_StopAfterLooking(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways})
	if _, err := e.svc.InterruptVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatalf("stop: %v", err)
	}
	vm := e.get(id)
	if vm.State != domain.VMStateStopped || vm.Paused || !vm.Held {
		t.Fatalf("stopped vm = %+v, want stopped, not paused, still held", vm)
	}
	// The host reboots: the restart policy must not bring it back.
	e.rt.setRunning(id, false)
	e.restart()
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("held vm started at boot: %+v", vm)
	}
}

// Hold must keep every start path from starting the VM.

func TestHold_RefusesAPIStart(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.HoldVM(ctx, id); err != nil {
		t.Fatalf("hold: %v", err)
	}
	wantInvalidState(t, "start held vm", e.svc.StartVM(ctx, id))
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("held vm started: %+v", vm)
	}
	if _, err := e.svc.ReleaseVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatalf("start after release: %v", err)
	}
}

func TestHold_NoRestartAtBoot(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []domain.RestartPolicy{domain.RestartPolicyOnBoot, domain.RestartPolicyAlways} {
		t.Run(string(policy), func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{RestartPolicy: policy})
			if _, err := e.svc.HoldVM(ctx, id); err != nil {
				t.Fatal(err)
			}
			e.rt.setRunning(id, false) // host reboot
			e.restart()
			if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.Held {
				t.Fatalf("held vm = %+v, want stopped and held", vm)
			}
		})
	}
}

func TestHold_NoCrashRestart(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	id := e.runAlways("web", domain.RestartStrategyImmediate)
	if _, err := e.svc.HoldVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	e.crash(id)
	e.wantNoRestart(id)
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("vm = %+v", vm)
	}
}

func TestHold_CancelsPendingRestart(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	id := e.runAlways("web", domain.RestartStrategyFixed)
	e.crash(id)
	if _, err := e.svc.HoldVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	e.wantNoRestart(id)
}

func TestHold_NoHealthRestart(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), RestartPolicy: domain.RestartPolicyAlways})
	e.checks(healthy, healthy)
	if _, err := e.svc.HoldVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	e.hr.set(func() { e.hr.next = broken })
	for range 30 {
		e.clock.advance(10 * time.Second)
		eventually(t, "idle", e.svc.HealthIdle)
	}
	if vm := e.get(id); vm.State != domain.VMStateRunning || vm.Health.Restarts != 0 || vm.Draining() {
		t.Fatalf("held vm = %+v", vm)
	}
	e.wantCounts(0, 0)
}

func TestHold_NotReaped(t *testing.T) {
	ctx := context.Background()
	for _, interrupt := range []bool{false, true} {
		e := newStopEnv(t)
		id := e.run(domain.CreateVMParams{IdleTimeoutSec: 60, MaxDurationSec: 60})
		var err error
		if interrupt {
			_, err = e.svc.InterruptVM(ctx, id)
		} else {
			_, err = e.svc.HoldVM(ctx, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		if n := e.svc.ReapExpiredVMs(ctx, time.Now().Add(24*time.Hour)); n != 0 {
			t.Fatalf("interrupt=%v: reaped %d held vms", interrupt, n)
		}
		if _, err := e.svc.GetVM(ctx, id); err != nil {
			t.Fatalf("interrupt=%v: held vm gone: %v", interrupt, err)
		}
	}
}
