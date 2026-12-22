// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func vmIDEnv(id string) string { return domain.VMIDEnvKey + "=" + id }

func countVMIDEnv(env []string) int {
	n := 0
	for _, e := range env {
		if len(e) > len(domain.VMIDEnvKey) && e[:len(domain.VMIDEnvKey)+1] == domain.VMIDEnvKey+"=" {
			n++
		}
	}
	return n
}

func TestCreateAndStartSetVMIDEnv(t *testing.T) {
	store, rt := newMockStore(), newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	ctx := context.Background()
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "id-vm", Image: "alpine:latest", Env: map[string]string{"A": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rt.lastCreateEnv, vmIDEnv(vm.ID)) || !slices.Contains(rt.lastCreateEnv, "A=1") {
		t.Fatalf("create env = %v, want %s and A=1", rt.lastCreateEnv, vmIDEnv(vm.ID))
	}
	// Nexus's own value is never stored or shown back to the caller.
	if _, ok := vm.Env[domain.VMIDEnvKey]; ok {
		t.Fatalf("returned env carries %s: %v", domain.VMIDEnvKey, vm.Env)
	}
	if stored := storedEnv(t, store, vm.ID); stored[domain.VMIDEnvKey] != "" {
		t.Fatalf("stored env carries %s: %v", domain.VMIDEnvKey, stored)
	}

	// Every start and restart sets it again, also after the env is replaced.
	for i := range 2 {
		if _, err := svc.UpdateEnv(ctx, vm.ID, map[string]string{"B": "2"}); err != nil {
			t.Fatal(err)
		}
		if err := svc.StartVM(ctx, vm.ID); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		if !slices.Contains(rt.lastStartEnv, vmIDEnv(vm.ID)) || countVMIDEnv(rt.lastStartEnv) != 1 {
			t.Fatalf("start %d env = %v, want one %s", i, rt.lastStartEnv, vmIDEnv(vm.ID))
		}
		if err := svc.StopVM(ctx, vm.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReservedVMIDEnvRefused(t *testing.T) {
	ctx := context.Background()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	_, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "bad", Image: "alpine:latest", Env: map[string]string{domain.VMIDEnvKey: "spoof"},
	})
	if !errors.Is(err, domain.ErrReservedEnvKey) || !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("create err = %v, want ErrReservedEnvKey", err)
	}
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte(domain.VMIDEnvKey)) {
		t.Fatalf("create err %v does not name %s", err, domain.VMIDEnvKey)
	}

	svc, store, id := newEnvVM(t, map[string]string{"A": "1"})
	if _, err := svc.PatchEnv(ctx, id, map[string]string{domain.VMIDEnvKey: "spoof"}, nil); !errors.Is(err, domain.ErrReservedEnvKey) {
		t.Fatalf("patch err = %v, want ErrReservedEnvKey", err)
	}
	if _, err := svc.UpdateEnv(ctx, id, map[string]string{domain.VMIDEnvKey: "spoof"}); !errors.Is(err, domain.ErrReservedEnvKey) {
		t.Fatalf("update err = %v, want ErrReservedEnvKey", err)
	}
	if got := storedEnv(t, store, id); len(got) != 1 || got["A"] != "1" {
		t.Fatalf("env changed on refused request: %v", got)
	}
}

// A VM whose stored env already carries the name (from before it was
// reserved) still gets its own ID: Nexus's value wins.
func TestVMIDEnvWinsOverStoredEnv(t *testing.T) {
	store, rt := newMockStore(), newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	ctx := context.Background()
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "old", Image: "alpine:latest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateEnv(ctx, vm.ID, map[string]string{domain.VMIDEnvKey: "stale"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rt.lastStartEnv, vmIDEnv(vm.ID)) || countVMIDEnv(rt.lastStartEnv) != 1 {
		t.Fatalf("start env = %v, want only %s", rt.lastStartEnv, vmIDEnv(vm.ID))
	}
}

func TestCloneAndImportGetTheirOwnVMID(t *testing.T) {
	ctx := context.Background()
	e := newNestedEnv(t, "")
	src := e.addStopped(t, "box", "", false, false)

	clone, err := e.svc.CloneSnapshot(ctx, src.ID, "s", "copy")
	if err != nil {
		t.Fatal(err)
	}
	if clone.ID == src.ID {
		t.Fatal("clone reused the source ID")
	}
	if !slices.Contains(e.runtime.lastCreateEnv, vmIDEnv(clone.ID)) || slices.Contains(e.runtime.lastCreateEnv, vmIDEnv(src.ID)) {
		t.Fatalf("clone create env = %v, want %s", e.runtime.lastCreateEnv, vmIDEnv(clone.ID))
	}
	if err := e.svc.StartVM(ctx, clone.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.runtime.lastStartEnv, vmIDEnv(clone.ID)) || countVMIDEnv(e.runtime.lastStartEnv) != 1 {
		t.Fatalf("clone start env = %v, want only %s", e.runtime.lastStartEnv, vmIDEnv(clone.ID))
	}

	var export bytes.Buffer
	if err := e.svc.ExportVM(ctx, "box", false, &export); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, "box"); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(ctx, &export, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.VM.ID == src.ID {
		t.Fatal("import reused the source ID")
	}
	if !slices.Contains(e.runtime.lastCreateEnv, vmIDEnv(res.VM.ID)) || slices.Contains(e.runtime.lastCreateEnv, vmIDEnv(src.ID)) {
		t.Fatalf("import create env = %v, want %s", e.runtime.lastCreateEnv, vmIDEnv(res.VM.ID))
	}
}
