// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"math"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func TestUpdateResources(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		cores, memMiB *int
		want          []int64 // CPU quota, CPU period, memory bytes at the next start
		wantErr       error
	}{
		{"cores alone", new(4), nil, []int64{400000, 100000, 2 << 30}, nil},
		{"memory alone", nil, new(8 << 10), []int64{200000, 100000, 8 << 30}, nil},
		{"both", new(1), new(1 << 10), []int64{100000, 100000, 1 << 30}, nil},
		{"memory in MiB", nil, new(768), []int64{200000, 100000, 768 << 20}, nil},
		{"0 removes the limit", new(0), new(0), []int64{0, 100000, 0}, nil},
		{"neither", nil, nil, nil, domain.ErrValidation},
		{"negative cores", new(-1), nil, nil, domain.ErrValidation},
		{"negative memory", new(4), new(-1), nil, domain.ErrValidation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, rt := newMockStore(), newMockRuntime()
			svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
			vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "web", Cores: 2, MemoryMiB: 2 << 10, Env: map[string]string{"A": "1"}, Shell: "/bin/sh"})
			if err != nil {
				t.Fatal(err)
			}
			before, _ := store.Get(ctx, vm.ID)
			want := *before
			rt.opOrder = nil

			got, err := svc.UpdateResources(ctx, "web", tc.cores, tc.memMiB)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil {
				want.Cores, want.MemoryMiB = int(tc.want[0]/100000), int(tc.want[2]>>20)
				if got.Cores != want.Cores || got.MemoryMiB != want.MemoryMiB {
					t.Errorf("returned %d cores, %d MiB", got.Cores, got.MemoryMiB)
				}
			}
			if stored, _ := store.Get(ctx, vm.ID); !reflect.DeepEqual(*stored, want) {
				t.Errorf("stored:\n got %+v\nwant %+v", *stored, want)
			}
			if tc.wantErr != nil {
				return
			}
			if err := svc.StartVM(ctx, vm.ID); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(rt.lastStartLimits, tc.want) {
				t.Errorf("limits at start = %v, want %v", rt.lastStartLimits, tc.want)
			}
			// Create and Delete would discard the root filesystem.
			if !slices.Equal(rt.opOrder, []string{"start"}) {
				t.Errorf("runtime calls = %v, want only a start", rt.opOrder)
			}
		})
	}
}

func TestUpdateResourcesNeedsStoppedVM(t *testing.T) {
	ctx := context.Background()
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "web", Cores: 2, Shell: "/bin/sh"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateResources(ctx, vm.ID, new(4), nil); !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("running: %v, want ErrInvalidState", err)
	}
	if got, _ := store.Get(ctx, vm.ID); got.Cores != 2 {
		t.Errorf("cores = %d, want 2", got.Cores)
	}
	if _, err := svc.UpdateResources(ctx, "missing", new(4), nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing: %v, want ErrNotFound", err)
	}
}

// The starts that nobody asks for apply the stored limits too.
func TestUpdateResourcesAppliedByAutomaticStarts(t *testing.T) {
	ctx := context.Background()
	want := []int64{400000, 100000, 0}

	t.Run("crash restart", func(t *testing.T) {
		e := newCrashEnv(t)
		vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{
			Name: "vm", Cores: 1, Shell: "/bin/sh", RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed,
		})
		if err != nil {
			t.Fatal(err)
		}
		id := vm.ID
		if _, err := e.svc.UpdateResources(ctx, id, new(4), nil); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.StartVM(ctx, id); err != nil {
			t.Fatal(err)
		}
		e.rt.mu.Lock()
		e.rt.lastStartLimits = nil
		e.rt.mu.Unlock()
		e.crash(id)
		e.wantRestartAfter(id, 5*time.Second)
		e.rt.mu.Lock()
		defer e.rt.mu.Unlock()
		if !slices.Equal(e.rt.lastStartLimits, want) {
			t.Errorf("limits = %v, want %v", e.rt.lastStartLimits, want)
		}
	})
	t.Run("daemon start", func(t *testing.T) {
		rt := newMockRuntime()
		svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{})
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Cores: 1, RestartPolicy: domain.RestartPolicyAlways})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateResources(ctx, vm.ID, new(4), nil); err != nil {
			t.Fatal(err)
		}
		svc.RestoreVMs(ctx)
		if !slices.Equal(rt.lastStartLimits, want) {
			t.Errorf("limits = %v, want %v", rt.lastStartLimits, want)
		}
	})
}

const resourcePolicy = `{
	"nexus": [
		{"principals": ["agent-a"], "capabilities": ["vm:launch"], "limits": {
			"max_cores": 8, "max_memory_gib": 16,
			"allow_do_not_reap": true, "max_persistent_cores": 4, "max_persistent_memory_gib": 8
		}},
		{"principals": ["agent-plain"], "capabilities": ["vm:launch"], "limits": {}},
		{"principals": ["agent-small"], "capabilities": ["vm:launch"], "limits": {"max_cores": 3}},
		{"principals": ["agent-p"], "capabilities": ["vm:launch"], "limits": {
			"allow_do_not_reap": true, "max_persistent_cores": 4, "max_persistent_memory_gib": 8
		}}
	]
}`

func TestUpdateResourcesQuota(t *testing.T) {
	type vmSpec struct {
		owner         string
		cores, memGiB int
		persistent    bool
	}
	for _, tc := range []struct {
		name          string
		vm            vmSpec
		others        []vmSpec
		as            string // default agent-a
		cores, memGiB *int
		refused       bool
	}{
		{name: "cores exactly at the limit", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, cores: new(5)},
		{name: "cores over the limit", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, cores: new(6), refused: true},
		{name: "memory exactly at the limit", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, memGiB: new(13)},
		{name: "memory over the limit", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, memGiB: new(14), refused: true},
		{name: "huge value", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, cores: new(math.MaxInt), refused: true},
		{name: "other owners don't count", vm: vmSpec{"agent-a", 2, 2, false}, others: []vmSpec{{"agent-plain", 30, 30, false}}, cores: new(8)},

		{name: "lowering while over", vm: vmSpec{"agent-a", 10, 20, false}, others: []vmSpec{{"agent-a", 10, 20, false}}, cores: new(9), memGiB: new(19)},
		{name: "lowering one, raising the other within its limit", vm: vmSpec{"agent-a", 20, 2, false}, cores: new(10), memGiB: new(16)},
		{name: "lowering one, raising the other over its limit", vm: vmSpec{"agent-a", 4, 2, false}, cores: new(1), memGiB: new(17), refused: true},

		{name: "persistent at the limit", vm: vmSpec{"agent-a", 1, 1, true}, others: []vmSpec{{"agent-a", 1, 2, true}, {"agent-a", 4, 4, false}}, cores: new(3), memGiB: new(6)},
		{name: "persistent cores over", vm: vmSpec{"agent-a", 1, 1, true}, others: []vmSpec{{"agent-a", 1, 1, true}}, cores: new(4), refused: true},
		{name: "persistent memory over", vm: vmSpec{"agent-a", 1, 1, true}, others: []vmSpec{{"agent-a", 1, 1, true}}, memGiB: new(8), refused: true},
		{name: "persistent lowering while over", vm: vmSpec{"agent-a", 7, 12, true}, cores: new(6), memGiB: new(11)},
		{name: "persistent without the permission", vm: vmSpec{"agent-plain", 1, 1, true}, as: "agent-plain", cores: new(2), refused: true},

		{name: "positive to 0 cores under a cap", vm: vmSpec{"agent-a", 2, 2, false}, cores: new(0), refused: true},
		{name: "positive to 0 memory under a cap", vm: vmSpec{"agent-a", 2, 2, false}, memGiB: new(0), refused: true},
		{name: "0 stays 0 under a cap", vm: vmSpec{"agent-a", 0, 2, false}, memGiB: new(1), refused: true},
		{name: "0 to positive within the cap", vm: vmSpec{"agent-a", 0, 0, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, cores: new(5), memGiB: new(13)},
		{name: "0 to positive over the cap", vm: vmSpec{"agent-a", 0, 2, false}, others: []vmSpec{{"agent-a", 3, 3, false}}, cores: new(6), refused: true},
		{name: "0 to positive, lowering memory while over", vm: vmSpec{"agent-a", 0, 20, false}, cores: new(1), memGiB: new(19)},
		{name: "positive to 0 uncapped", vm: vmSpec{"agent-plain", 2, 2, false}, as: "agent-plain", cores: new(0), memGiB: new(0)},
		{name: "positive to 0 memory, only cores capped", vm: vmSpec{"agent-small", 2, 2, false}, as: "agent-small", memGiB: new(0)},
		{name: "persistent positive to 0", vm: vmSpec{"agent-p", 1, 1, true}, as: "agent-p", cores: new(0), refused: true},
		{name: "persistent 0 to positive within the cap", vm: vmSpec{"agent-p", 0, 0, true}, as: "agent-p", cores: new(4), memGiB: new(8)},
		{name: "persistent 0 to positive over the cap", vm: vmSpec{"agent-p", 0, 1, true}, as: "agent-p", cores: new(5), refused: true},
		{name: "not persistent, persistent caps don't apply", vm: vmSpec{"agent-p", 2, 2, false}, as: "agent-p", cores: new(0)},

		{name: "unlimited caller, owner's limit", vm: vmSpec{"agent-a", 2, 2, false}, as: "agent-plain", cores: new(9), refused: true},
		{name: "unlimited caller, within owner's limit", vm: vmSpec{"agent-a", 2, 2, false}, as: "agent-plain", cores: new(8)},
		{name: "limited caller, owner's higher limit", vm: vmSpec{"agent-a", 2, 2, false}, as: "agent-small", cores: new(8)},
		{name: "owner not in the policy, caller's limit", vm: vmSpec{"gone", 1, 1, false}, others: []vmSpec{{"gone", 1, 1, false}}, as: "agent-small", cores: new(3), refused: true},
		{name: "loopback is not limited", vm: vmSpec{"agent-a", 2, 2, false}, as: "loopback", cores: new(99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pe, err := auth.ParsePolicy([]byte(resourcePolicy))
			if err != nil {
				t.Fatal(err)
			}
			store := newMockStore()
			svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})
			svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
			for i, v := range append([]vmSpec{tc.vm}, tc.others...) {
				vm := &domain.VM{ID: string(rune('a' + i)), Name: "vm-" + string(rune('a'+i)), Owner: v.owner, State: domain.VMStateStopped, Cores: v.cores, MemoryMiB: v.memGiB << 10}
				if v.persistent {
					vm.Tags = []string{domain.TagDoNotReap}
				}
				if err := store.Create(context.Background(), vm); err != nil {
					t.Fatal(err)
				}
			}
			p := auth.Principal{Subject: "agent-a", AuthMethod: "apikey"}
			if tc.as != "" {
				p.Subject = tc.as
			}
			if tc.as == "loopback" {
				p.AuthMethod = "loopback"
			}
			wantCores, wantMem := tc.vm.cores, tc.vm.memGiB
			var memMiB *int
			if tc.memGiB != nil {
				memMiB = new(*tc.memGiB << 10)
			}
			_, err = svc.UpdateResources(auth.WithPrincipal(context.Background(), p), "a", tc.cores, memMiB)
			if tc.refused {
				if !errors.Is(err, domain.ErrForbidden) {
					t.Errorf("err = %v, want ErrForbidden", err)
				}
			} else {
				if err != nil {
					t.Errorf("err = %v", err)
				}
				if tc.cores != nil {
					wantCores = *tc.cores
				}
				if tc.memGiB != nil {
					wantMem = *tc.memGiB
				}
			}
			if got, _ := store.Get(context.Background(), "a"); got.Cores != wantCores || got.MemoryMiB != wantMem<<10 {
				t.Errorf("stored %d cores, %d MiB; want %d, %d GiB", got.Cores, got.MemoryMiB, wantCores, wantMem)
			}
		})
	}
}

// VMs still being created count, and concurrent updates can't both take what is
// left.
func TestUpdateResourcesQuotaConcurrent(t *testing.T) {
	e := newQuotaEnv(t, 5) // max_cores 4
	for _, name := range []string{"one", "two"} {
		if err := e.store.Create(context.Background(), &domain.VM{
			ID: name, Name: name, Owner: "agent-a", State: domain.VMStateStopped, Image: "img", Cores: 1,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		}); err != nil {
			t.Fatal(err)
		}
	}
	created := make(chan error, 1)
	go func() {
		_, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "new", Cores: 1, Shell: "/bin/sh"})
		created <- err
	}()
	<-e.gate.entered

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"one", "two"} {
		wg.Go(func() { _, errs[i] = e.svc.UpdateResources(e.agent, name, new(2), nil) })
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Errorf("errors = %v, want exactly one refusal", errs)
	}
	close(e.gate.release)
	if err := <-created; err != nil {
		t.Errorf("create: %v", err)
	}
}
