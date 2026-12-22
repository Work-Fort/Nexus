// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// A VM without a core or memory limit (0) can use the whole host, so under a
// policy that caps that resource it must ask for an explicit amount.
const zeroLimitPolicy = `{
	"nexus": [
		{"principals": ["capped"], "capabilities": ["vm:launch"], "limits": {
			"max_cores": 8, "max_memory_gib": 16, "allow_do_not_reap": true
		}},
		{"principals": ["cores-only"], "capabilities": ["vm:launch"], "limits": {"max_cores": 8}},
		{"principals": ["pcapped"], "capabilities": ["vm:launch"], "limits": {
			"allow_do_not_reap": true, "max_persistent_cores": 4, "max_persistent_memory_gib": 8
		}},
		{"principals": ["free"], "capabilities": ["vm:launch"], "limits": {"allow_do_not_reap": true}}
	]
}`

// storeVM stores a stopped VM with snapshot "s", owned by owner.
func (e quotaEnv) storeVM(t *testing.T, id, owner string, cores, memGiB int, tags ...string) {
	t.Helper()
	ctx := context.Background()
	if err := e.store.Create(ctx, &domain.VM{
		ID: id, Name: id, Owner: owner, State: domain.VMStateStopped, Tags: tags,
		Cores: cores, MemoryMiB: memGiB << 10, Image: "alpine:latest",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-" + id, VMID: id, Name: "s"}); err != nil {
		t.Fatal(err)
	}
}

func TestZeroLimitsUnderCappedPolicy(t *testing.T) {
	tag := []string{domain.TagDoNotReap}
	tests := []struct {
		name          string
		as            string
		cores, memGiB int
		tags          []string
		refused       bool
	}{
		{"no cores under max_cores", "capped", 0, 2, nil, true},
		{"no memory under max_memory_gib", "capped", 2, 0, nil, true},
		{"neither under both caps", "capped", 0, 0, nil, true},
		{"both explicit", "capped", 2, 2, nil, false},
		{"no memory, memory uncapped", "cores-only", 2, 0, nil, false},
		{"no cores, cores capped", "cores-only", 0, 2, nil, true},
		{"uncapped", "free", 0, 0, nil, false},
		{"persistent without cores", "pcapped", 0, 2, tag, true},
		{"persistent without memory", "pcapped", 2, 0, tag, true},
		{"persistent explicit", "pcapped", 2, 2, tag, false},
		{"not persistent, persistent caps don't apply", "pcapped", 0, 0, nil, false},
		{"persistent, uncapped", "free", 0, 0, tag, false},
	}
	check := func(t *testing.T, refused bool, err error) {
		t.Helper()
		if refused {
			wantForbidden(t, "request", err)
		} else if err != nil {
			t.Fatalf("err = %v", err)
		}
	}
	for _, tt := range tests {
		t.Run("create/"+tt.name, func(t *testing.T) {
			e := newPolicyEnv(t, zeroLimitPolicy)
			e.openGate()
			vm, err := e.svc.CreateVM(as(tt.as), domain.CreateVMParams{Name: "new", Cores: tt.cores, MemoryMiB: tt.memGiB << 10, Tags: tt.tags})
			check(t, tt.refused, err)
			if err == nil && (vm.Cores != tt.cores || vm.MemoryMiB != tt.memGiB<<10) {
				t.Errorf("vm = %d cores, %d MiB", vm.Cores, vm.MemoryMiB)
			}
		})
		t.Run("import/"+tt.name, func(t *testing.T) {
			e := newPolicyEnv(t, zeroLimitPolicy)
			e.openGate()
			res, err := e.svc.ImportVM(as(tt.as), rawArchive(t, app.ExportManifest{
				VM: app.ManifestVM{Cores: tt.cores, MemoryGiB: tt.memGiB, Tags: tt.tags},
			}, 0), false)
			check(t, tt.refused, err)
			if err != nil {
				if vms, _ := e.counts(t); vms != 0 {
					t.Errorf("%d VMs after a refusal", vms)
				}
				return
			}
			got, err := e.store.Get(context.Background(), res.VM.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Cores != tt.cores || got.MemoryMiB != tt.memGiB<<10 {
				t.Errorf("imported = %d cores, %d MiB, want %d, %d GiB", got.Cores, got.MemoryMiB, tt.cores, tt.memGiB)
			}
		})
		if tt.tags != nil {
			continue // a clone doesn't keep tags
		}
		t.Run("clone/"+tt.name, func(t *testing.T) {
			e := newPolicyEnv(t, zeroLimitPolicy)
			e.openGate()
			// The source is someone else's, so only the clone counts.
			e.storeVM(t, "src", "free", tt.cores, tt.memGiB)
			_, err := e.svc.CloneSnapshot(as(tt.as), "src", "s", "copy")
			check(t, tt.refused, err)
		})
	}
}

func TestSetTagsPersistentZeroLimits(t *testing.T) {
	tests := []struct {
		name          string
		as            string
		cores, memGiB int
		refused       bool
	}{
		{"no cores", "pcapped", 0, 2, true},
		{"no memory", "pcapped", 2, 0, true},
		{"explicit", "pcapped", 2, 2, false},
		{"uncapped", "free", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newPolicyEnv(t, zeroLimitPolicy)
			e.openGate()
			e.storeVM(t, "vm", tt.as, tt.cores, tt.memGiB)
			_, err := e.svc.SetTags(as(tt.as), "vm", []string{domain.TagDoNotReap})
			if tt.refused {
				wantForbidden(t, "SetTags", err)
			} else if err != nil {
				t.Fatal(err)
			}
			got, err := e.store.Get(context.Background(), "vm")
			if err != nil {
				t.Fatal(err)
			}
			if domain.HasTag(got.Tags, domain.TagDoNotReap) == tt.refused {
				t.Errorf("tags = %v", got.Tags)
			}
		})
	}
}

func TestManifestRejectsNegativeResources(t *testing.T) {
	for _, vm := range []app.ManifestVM{{Cores: -1}, {MemoryGiB: -1}, {MemoryMiB: -1}} {
		vm.Name, vm.Image = "x", "alpine:latest"
		m := app.ExportManifest{Version: 1, VM: vm}
		if err := m.Validate(); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("Validate(%+v) = %v, want ErrValidation", vm, err)
		}
		e := newPolicyEnv(t, zeroLimitPolicy)
		e.openGate()
		if _, err := e.svc.ImportVM(as("free"), rawArchive(t, m, 0), false); err == nil {
			t.Errorf("ImportVM(%+v) succeeded", vm)
		}
	}
}

func TestExportKeepsResources(t *testing.T) {
	e := newPolicyEnv(t, zeroLimitPolicy)
	e.openGate()
	e.storeVM(t, "vm", "capped", 3, 5)
	var buf bytes.Buffer
	if err := e.svc.ExportVM(as("capped"), "vm", false, &buf); err != nil {
		t.Fatal(err)
	}
	archiveBytes := buf.Bytes()
	m := manifestOf(t, archiveBytes)
	if m.VM.Cores != 3 || m.VM.MemoryMiB != 5<<10 || m.VM.MemoryGiB != 5 {
		t.Fatalf("manifest = %d cores, %d MiB (%d GiB), want 3, 5120 (5)", m.VM.Cores, m.VM.MemoryMiB, m.VM.MemoryGiB)
	}
	if err := e.svc.DeleteVM(as("capped"), "vm"); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(as("capped"), bytes.NewReader(archiveBytes), false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Get(context.Background(), res.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cores != 3 || got.MemoryMiB != 5<<10 {
		t.Errorf("imported = %d cores, %d MiB, want 3, 5 GiB", got.Cores, got.MemoryMiB)
	}
}

// An export keeps a MiB limit exactly, with memory_gib rounded up for older
// readers, and an import reads it back exactly.
func TestExportKeepsMiBMemory(t *testing.T) {
	e := newPolicyEnv(t, zeroLimitPolicy)
	e.openGate()
	ctx := context.Background()
	if err := e.store.Create(ctx, &domain.VM{
		ID: "vm", Name: "vm", Owner: "free", State: domain.VMStateStopped, MemoryMiB: 768, Image: "alpine:latest",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(as("free"), "vm", false, &buf); err != nil {
		t.Fatal(err)
	}
	archiveBytes := buf.Bytes()
	m := manifestOf(t, archiveBytes)
	if m.VM.MemoryMiB != 768 || m.VM.MemoryGiB != 1 {
		t.Fatalf("manifest = %d MiB, %d GiB, want 768, 1", m.VM.MemoryMiB, m.VM.MemoryGiB)
	}
	if err := e.svc.DeleteVM(as("free"), "vm"); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(as("free"), bytes.NewReader(archiveBytes), false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Get(ctx, res.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MemoryMiB != 768 {
		t.Errorf("imported = %d MiB, want 768", got.MemoryMiB)
	}
}
