// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// A runc VM's cgroup limit is its memory limit in MiB, exactly.
func TestCreateVMMemoryMiBLimit(t *testing.T) {
	ctx := context.Background()
	store, rt := newMockStore(), newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "lead", MemoryMiB: 768})
	if err != nil {
		t.Fatal(err)
	}
	if vm.MemoryMiB != 768 {
		t.Errorf("vm.MemoryMiB = %d, want 768", vm.MemoryMiB)
	}
	if rt.lastMemoryBytes != 768<<20 {
		t.Errorf("cgroup memory limit = %d bytes, want %d", rt.lastMemoryBytes, 768<<20)
	}
}

// Kata refuses a limit below its minimum with a validation error (HTTP 400),
// on create and on update-resources; runc takes any positive limit.
func TestKataMemoryMinimum(t *testing.T) {
	ctx := context.Background()
	store, rt := newMockStore(), newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "tiny", Runtime: kataRT, MemoryMiB: domain.KataMinMemoryMiB - 1}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("kata create below minimum: err = %v, want ErrValidation", err)
	}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "small", Runtime: kataRT, MemoryMiB: domain.KataMinMemoryMiB})
	if err != nil {
		t.Fatalf("kata create at minimum: %v", err)
	}
	if _, err := svc.UpdateResources(ctx, vm.ID, nil, new(128)); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("kata update below minimum: err = %v, want ErrValidation", err)
	}
	if _, err := svc.UpdateResources(ctx, vm.ID, nil, new(768)); err != nil {
		t.Fatalf("kata update to 768 MiB: %v", err)
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "runc-tiny", Runtime: runcRT, MemoryMiB: 64}); err != nil {
		t.Fatalf("runc create at 64 MiB: %v", err)
	}
}

// Quota caps stay in GiB and are compared in MiB: under a 1 GiB cap, 768 MiB
// and 256 MiB fit together, and one more MiB does not.
func TestMemoryQuotaInMiB(t *testing.T) {
	const policy = `{"nexus": [{"principals": ["lead"], "capabilities": ["vm:launch"], "limits": {"max_memory_gib": 1}}]}`
	e := newPolicyEnv(t, policy)
	e.openGate()
	if _, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "a", MemoryMiB: 768}); err != nil {
		t.Fatalf("768 MiB under a 1 GiB cap: %v", err)
	}
	wantForbidden(t, "512 MiB more", func() error {
		_, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "b", MemoryMiB: 512})
		return err
	}())
	b, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "b", MemoryMiB: 256})
	if err != nil {
		t.Fatalf("256 MiB to exactly 1 GiB: %v", err)
	}
	if err := e.svc.StopVM(as("lead"), b.ID); err != nil && !errors.Is(err, domain.ErrInvalidState) {
		t.Fatal(err)
	}
	wantForbidden(t, "raising b by 1 MiB", func() error {
		_, err := e.svc.UpdateResources(as("lead"), b.ID, nil, new(257))
		return err
	}())
	if _, err := e.svc.UpdateResources(as("lead"), b.ID, nil, new(128)); err != nil {
		t.Fatalf("lowering b to 128 MiB: %v", err)
	}
}

// Persistent caps are compared in MiB too.
func TestPersistentMemoryQuotaInMiB(t *testing.T) {
	const policy = `{"nexus": [{"principals": ["lead"], "capabilities": ["vm:launch"], "limits": {"allow_do_not_reap": true, "max_persistent_memory_gib": 1}}]}`
	e := newPolicyEnv(t, policy)
	e.openGate()
	tag := []string{domain.TagDoNotReap}
	if _, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "a", Tags: tag, MemoryMiB: 768}); err != nil {
		t.Fatalf("768 MiB under a 1 GiB persistent cap: %v", err)
	}
	wantForbidden(t, "257 MiB more", func() error {
		_, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "b", Tags: tag, MemoryMiB: 257})
		return err
	}())
	if _, err := e.svc.CreateVM(as("lead"), domain.CreateVMParams{Name: "b", Tags: tag, MemoryMiB: 256}); err != nil {
		t.Fatalf("256 MiB to exactly 1 GiB: %v", err)
	}
}

// Kata admission counts declared memory in MiB: with a cap of 32 GiB, VMs of
// 31.75 GiB and 256 MiB fill it exactly, and one more MiB is refused.
func TestKataAdmissionInMiB(t *testing.T) {
	svc, _ := newRatioSvc(t)
	ctx := context.Background()
	reserve := []string{domain.TagReserveMemory}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "a", Runtime: kataRT, MemoryMiB: 31<<10 + 768, Tags: reserve}); err != nil {
		t.Fatalf("31.75 GiB: %v", err)
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "b", Runtime: kataRT, MemoryMiB: 256, Tags: reserve}); err != nil {
		t.Fatalf("256 MiB to exactly the cap: %v", err)
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "c", Runtime: kataRT, MemoryMiB: domain.KataMinMemoryMiB, Tags: reserve}); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("over the cap: err = %v, want ErrInsufficientCapacity", err)
	}
}
