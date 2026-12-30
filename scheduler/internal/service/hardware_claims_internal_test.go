// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type hwInventory struct{ inv rootdomain.HostInventory }

func (f hwInventory) Probe(context.Context) (rootdomain.HostInventory, error) { return f.inv, nil }

// A job's devices (its device classes, resolved on this node) are reserved shared in the
// node's ledger, keyed by physical device: a VM holding one exclusively, through another
// alias path, refuses the job, and a job using it refuses the VM. Jobs share it.
func TestJobDeviceKeysConflictWithExclusiveVMHold(t *testing.T) {
	real := deviceKeyOf
	t.Cleanup(func() { deviceKeyOf = real })
	deviceKeyOf = func(p string) string {
		switch p {
		case "/dev/dri/renderD128", "/dev/char/226:128":
			return "char:226:128"
		}
		return "path:" + p
	}
	l := rootdomain.NewHardwareClaimLedger(0)
	r := &Runner{cfg: Config{Policy: &domain.Policy{}}, hw: l, inv: hwInventory{rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{rootdomain.DeviceClassGPU: {{Path: "/dev/dri/renderD128", Shared: true}}},
	}}}
	job := func(id string) *domain.Job {
		return &domain.Job{ID: id, Spec: domain.JobSpec{DeviceClasses: []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}}}
	}
	ctx := context.Background()

	vm := rootdomain.HardwareClaim{Owner: rootdomain.HardwareClaimVMPrefix + "v1", VM: "v1", MemoryBytes: 1 << 30, ExclusiveKeys: []string{"char:226:128"}}
	if err := l.Reserve(vm); err != nil {
		t.Fatal(err)
	}
	if err := r.reserveJobHardware(ctx, job("j1"), 0); !errors.Is(err, rootdomain.ErrInsufficientCapacity) {
		t.Fatalf("job beside a VM holding its device exclusively: %v", err)
	}
	l.Release(vm.Owner)
	if err := r.reserveJobHardware(ctx, job("j1"), 0); err != nil {
		t.Fatalf("job once the VM stopped: %v", err)
	}
	if err := r.reserveJobHardware(ctx, job("j2"), 0); err != nil {
		t.Fatalf("a second job shares the device: %v", err)
	}
	if err := l.Reserve(vm); !errors.Is(err, rootdomain.ErrInsufficientCapacity) {
		t.Fatalf("VM claiming exclusively a device jobs use: %v", err)
	}
	c, ok := l.Claim(rootdomain.HardwareClaimJobPrefix + "j1")
	if !ok || len(c.SharedKeys) != 1 || c.SharedKeys[0] != "char:226:128" || len(c.ExclusiveKeys) != 0 {
		t.Fatalf("job claim %+v", c)
	}
}

// A quiet job's claim holds the machine: no hardware VM may start beside it, and it may not
// start beside one.
func TestQuietJobHoldsMachineAgainstVMs(t *testing.T) {
	l := rootdomain.NewHardwareClaimLedger(0)
	r := &Runner{cfg: Config{Policy: &domain.Policy{}}, hw: l}
	ctx := context.Background()
	quiet := &domain.Job{ID: "bench", Spec: domain.JobSpec{Quiet: true}}
	vm := rootdomain.HardwareClaim{Owner: rootdomain.HardwareClaimVMPrefix + "v1", VM: "v1", MemoryBytes: 1 << 30}
	if err := r.reserveJobHardware(ctx, quiet, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(vm); !errors.Is(err, rootdomain.ErrInsufficientCapacity) {
		t.Fatalf("VM start beside a running quiet job: %v", err)
	}
	r.releaseJobClaim(quiet)
	if err := l.Reserve(vm); err != nil {
		t.Fatalf("VM start once the quiet job ended: %v", err)
	}
	if err := r.reserveJobHardware(ctx, quiet, 0); !errors.Is(err, rootdomain.ErrInsufficientCapacity) {
		t.Fatalf("quiet job beside a hardware VM: %v", err)
	}
	// a plain job without devices or memory takes no claim
	if err := r.reserveJobHardware(ctx, &domain.Job{ID: "plain"}, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Claim(rootdomain.HardwareClaimJobPrefix + "plain"); ok {
		t.Fatal("a plain job took a claim")
	}
}

// A VM that stops wakes the lanes: jobs held for its memory, devices or the machine look again.
func TestVMReleaseWakesRunner(t *testing.T) {
	l := rootdomain.NewHardwareClaimLedger(0)
	l.ReconcileVMs([]rootdomain.HardwareClaim{{Owner: rootdomain.HardwareClaimVMPrefix + "v1", VM: "v1"}})
	r := newRunner(Config{Policy: &domain.Policy{}}, Deps{HardwareClaims: l, Log: slog.New(slog.DiscardHandler)}, nil)
	select {
	case <-r.wakeCh:
	default:
	}
	l.Release(rootdomain.HardwareClaimVMPrefix + "v1")
	select {
	case <-r.wakeCh:
	default:
		t.Fatal("releasing a VM claim did not wake the runner")
	}
}
