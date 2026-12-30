// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const renderKey = "char:226:128"

// hwVM creates a stopped VM holding the exclusive render node through one
// alias path (the job below names the other alias: one physical key).
func hwVM(t *testing.T, name string) (context.Context, *domain.HardwareClaimLedger, func() (*domain.VM, error), *mockRuntimeFacade) {
	t.Helper()
	ctx := context.Background()
	svc, store, rt, devStore := newSvcWithDevices()
	l := domain.NewHardwareClaimLedger(0)
	svc.SetHardwareClaimLedger(l)
	devStore.devices["render"] = &domain.Device{ID: "render", Name: "render", HostPath: "/dev/dri/by-path/pci-0000:c4:00.0-render",
		Class: domain.DeviceClassGPU, PhysicalKey: renderKey}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 1024, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, "render", vm.ID); err != nil {
		t.Fatal(err)
	}
	return ctx, l, func() (*domain.VM, error) { return store.Get(ctx, vm.ID) }, &mockRuntimeFacade{svc: svc, rt: rt, id: vm.ID}
}

type mockRuntimeFacade struct {
	svc interface {
		StartVM(context.Context, string) error
		StopVM(context.Context, string) error
		DeleteVM(context.Context, string) error
		ReconcileHardwareClaims(context.Context) error
	}
	rt *mockRuntime
	id string
}

func jobClaim() domain.HardwareClaim {
	// the job resolved /dev/dri/renderD128, the same physical device; jobs use it shared
	return domain.HardwareClaim{Owner: domain.HardwareClaimJobPrefix + "bench", SharedKeys: []string{renderKey}}
}

// A running quiet job holds the machine: a hardware VM start is refused until it ends.
func TestHardwareClaims_VMStartRefusedWhileQuietJobRuns(t *testing.T) {
	ctx, l, _, f := hwVM(t, "gpu")
	quiet := domain.HardwareClaim{Owner: domain.HardwareClaimJobPrefix + "quiet", MachineExclusive: true}
	if err := l.Reserve(quiet); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.StartVM(ctx, f.id); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("start beside a quiet job: %v, want ErrInsufficientCapacity", err)
	}
	if len(l.Claims()) != 1 {
		t.Fatalf("the refused start left a claim: %+v", l.Claims())
	}
	l.Release(quiet.Owner)
	if err := f.svc.StartVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
}

func TestHardwareClaims_VMStartRefusedWhileJobHoldsDevice(t *testing.T) {
	ctx, l, _, f := hwVM(t, "gpu")
	if err := l.Reserve(jobClaim()); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.StartVM(ctx, f.id); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("start beside a job holding the device: %v, want ErrInsufficientCapacity", err)
	}
	l.Release(jobClaim().Owner)
	if err := f.svc.StartVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(jobClaim()); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("job beside a running VM holding the device: %v", err)
	}
	sum := l.VMSummaries()
	if len(sum) != 1 || sum[0].VM != "gpu" || sum[0].MemoryMiB != 1024 || len(sum[0].Classes) != 1 || sum[0].Classes[0] != domain.DeviceClassGPU {
		t.Fatalf("claims %+v", sum)
	}
}

// A VM start and a job start racing for one exclusive physical device: one wins.
func TestHardwareClaims_ConcurrentVMAndJobStartSerialize(t *testing.T) {
	for range 20 {
		ctx, l, _, f := hwVM(t, "race")
		var wg sync.WaitGroup
		var vmErr, jobErr error
		wg.Go(func() { vmErr = f.svc.StartVM(ctx, f.id) })
		wg.Go(func() { jobErr = l.Reserve(jobClaim()) })
		wg.Wait()
		if (vmErr == nil) == (jobErr == nil) {
			t.Fatalf("vm err %v, job err %v: want exactly one to succeed", vmErr, jobErr)
		}
		for _, err := range []error{vmErr, jobErr} {
			if err != nil && !errors.Is(err, domain.ErrInsufficientCapacity) {
				t.Fatalf("loser error %v, want ErrInsufficientCapacity", err)
			}
		}
		if len(l.Claims()) != 1 {
			t.Fatalf("claims %+v", l.Claims())
		}
	}
}

func TestHardwareClaims_ReleasedOnLaunchFailureStopAndDelete(t *testing.T) {
	ctx, l, _, f := hwVM(t, "life")
	f.rt.startErr = errors.New("boot failed")
	if err := f.svc.StartVM(ctx, f.id); err == nil {
		t.Fatal("start should fail")
	}
	if n := len(l.Claims()); n != 0 {
		t.Fatalf("launch failure left %d claims", n)
	}
	f.rt.startErr = nil
	if err := f.svc.StartVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	if l.HardwareVMs() != 1 {
		t.Fatal("running VM holds no claim")
	}
	if err := f.svc.StopVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	if l.HardwareVMs() != 0 {
		t.Fatal("stop left the claim")
	}
	if err := f.svc.StartVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.DeleteVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	if l.HardwareVMs() != 0 {
		t.Fatal("delete left the claim")
	}
}

// A daemon restart rebuilds the claims from the VMs running: stale ones go,
// running hardware VMs are counted.
func TestHardwareClaims_ReconcileFromRunningVMs(t *testing.T) {
	ctx, l, get, f := hwVM(t, "boot")
	if err := f.svc.StartVM(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	// a fresh ledger with a phantom claim, as after a crash
	fresh := domain.NewHardwareClaimLedger(0)
	_ = fresh.Reserve(domain.HardwareClaim{Owner: domain.HardwareClaimVMPrefix + "gone", ExclusiveKeys: []string{"char:1:1"}})
	svc := f.svc.(interface {
		SetHardwareClaimLedger(*domain.HardwareClaimLedger)
	})
	svc.SetHardwareClaimLedger(fresh)
	if err := f.svc.ReconcileHardwareClaims(ctx); err != nil {
		t.Fatal(err)
	}
	if vm, _ := get(); vm.State != domain.VMStateRunning {
		t.Fatalf("vm state %s", vm.State)
	}
	cs := fresh.Claims()
	if len(cs) != 1 || cs[0].Owner != domain.HardwareClaimVMPrefix+f.id || len(cs[0].ExclusiveKeys) != 1 || cs[0].ExclusiveKeys[0] != renderKey {
		t.Fatalf("reconciled claims %+v", cs)
	}
	_ = l
}
