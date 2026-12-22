// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func newEnvVM(t *testing.T, env map[string]string) (*app.VMService, *mockStore, string) {
	t.Helper()
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "env-vm", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "io.containerd.runc.v2", Env: env,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return svc, store, vm.ID
}

func storedEnv(t *testing.T, store *mockStore, id string) map[string]string {
	t.Helper()
	vm, err := store.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("store get: %v", err)
	}
	return vm.Env
}

func TestPatchEnvMergesAndUnsets(t *testing.T) {
	svc, store, id := newEnvVM(t, map[string]string{
		"SHARKFIN_URL": "https://chat", "HIVE_URL": "https://hive", "OLD": "x",
	})

	vm, err := svc.PatchEnv(context.Background(), "env-vm",
		map[string]string{"ADJUTANT_SHARKFIN_HANDLE": "nexus", "HIVE_URL": "https://hive2"},
		[]string{"OLD", "NEVER_SET"})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	want := map[string]string{
		"SHARKFIN_URL":             "https://chat",
		"HIVE_URL":                 "https://hive2",
		"ADJUTANT_SHARKFIN_HANDLE": "nexus",
	}
	if !maps.Equal(vm.Env, want) {
		t.Errorf("returned env = %v, want %v", vm.Env, want)
	}
	if got := storedEnv(t, store, id); !maps.Equal(got, want) {
		t.Errorf("stored env = %v, want %v", got, want)
	}
}

func TestPatchEnvEmptyValueIsKept(t *testing.T) {
	svc, store, id := newEnvVM(t, map[string]string{"A": "1"})
	if _, err := svc.PatchEnv(context.Background(), id, map[string]string{"EMPTY": ""}, nil); err != nil {
		t.Fatalf("patch: %v", err)
	}
	got := storedEnv(t, store, id)
	if v, ok := got["EMPTY"]; !ok || v != "" || got["A"] != "1" {
		t.Errorf("stored env = %v, want A=1 and EMPTY=\"\"", got)
	}
}

func TestPatchEnvRejectsBadInput(t *testing.T) {
	cases := []struct {
		name  string
		set   map[string]string
		unset []string
	}{
		{"set and unset same key", map[string]string{"A": "2"}, []string{"A"}},
		{"empty key", map[string]string{"": "v"}, nil},
		{"key with equals", map[string]string{"A=B": "v"}, nil},
		{"unset key with NUL", nil, []string{"A\x00"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, id := newEnvVM(t, map[string]string{"A": "1"})
			_, err := svc.PatchEnv(context.Background(), id, tc.set, tc.unset)
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("err = %v, want ErrValidation", err)
			}
			if got := storedEnv(t, store, id); !maps.Equal(got, map[string]string{"A": "1"}) {
				t.Errorf("env changed on rejected patch: %v", got)
			}
		})
	}
}

func TestPatchEnvUnknownVM(t *testing.T) {
	svc, _, _ := newEnvVM(t, nil)
	if _, err := svc.PatchEnv(context.Background(), "missing", map[string]string{"A": "1"}, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestPatchEnvConcurrentPatchesKeepEveryKey(t *testing.T) {
	svc, store, id := newEnvVM(t, map[string]string{"BASE": "1"})
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.PatchEnv(context.Background(), id, map[string]string{fmt.Sprintf("K%d", i): "v"}, nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("patch: %v", err)
		}
	}
	got := storedEnv(t, store, id)
	if len(got) != n+1 {
		t.Fatalf("stored env has %d keys, want %d: %v", len(got), n+1, got)
	}
}

func TestUpdateEnvStillReplaces(t *testing.T) {
	svc, store, id := newEnvVM(t, map[string]string{"A": "1", "B": "2"})
	if _, err := svc.UpdateEnv(context.Background(), id, map[string]string{"C": "3"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if got := storedEnv(t, store, id); !maps.Equal(got, map[string]string{"C": "3"}) {
		t.Errorf("stored env = %v, want only C=3", got)
	}
	if _, err := svc.UpdateEnv(context.Background(), id, map[string]string{"": "x"}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty key err = %v, want ErrValidation", err)
	}
}

// Start must pass the env even when the user has none left, or the runtime
// keeps the removed variables in the container spec; only NEXUS_VM_ID stays.
func TestStartVMPassesEmptyEnvAfterClearing(t *testing.T) {
	for name, clearEnv := range map[string]func(*app.VMService, string) error{
		"replace with nothing": func(svc *app.VMService, id string) error {
			_, err := svc.UpdateEnv(context.Background(), id, map[string]string{})
			return err
		},
		"unset the last key": func(svc *app.VMService, id string) error {
			_, err := svc.PatchEnv(context.Background(), id, nil, []string{"A"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			rt := newMockRuntime()
			svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{})
			vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
				Name: "env-vm", Image: "alpine:latest", Env: map[string]string{"A": "1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := clearEnv(svc, vm.ID); err != nil {
				t.Fatal(err)
			}
			if err := svc.StartVM(context.Background(), vm.ID); err != nil {
				t.Fatal(err)
			}
			if want := []string{domain.VMIDEnvKey + "=" + vm.ID}; !slices.Equal(rt.lastStartEnv, want) {
				t.Fatalf("start env = %#v, want only %v", rt.lastStartEnv, want)
			}
		})
	}
}

func TestStartVMPassesCDIDevices(t *testing.T) {
	rt := newMockRuntime()
	devices := newMockDeviceStore()
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{}, app.WithDeviceStore(devices))
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "gpu-vm", Image: "alpine:latest"})
	if err != nil {
		t.Fatal(err)
	}
	for id, path := range map[string]string{"cdi": "vendor.example/gpu=0", "node": "/dev/null"} {
		if err := devices.CreateDevice(context.Background(), &domain.Device{ID: id, Name: id, HostPath: path, VMID: vm.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	if len(rt.lastStartDevs) != 1 || rt.lastStartDevs[0].HostPath != "vendor.example/gpu=0" {
		t.Fatalf("start devices = %+v, want only the CDI device", rt.lastStartDevs)
	}
}
