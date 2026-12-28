// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

const (
	kata = "io.containerd.kata.v2"
	runc = "io.containerd.runc.v2"
)

// newNestedEnv is a host with a default runtime. Every policy grants vm:launch
// to everyone.
func newNestedEnv(t *testing.T, defaultRuntime string) quotaEnv {
	t.Helper()
	e := newQuotaEnv(t, 9)
	e.openGate()
	app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: defaultRuntime})(e.svc)
	app.WithTemplateStore(e.store)(e.svc)
	e.runtime.detectDistro = "alpine"
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["plain", "full", "own", "tagged"], "capabilities": ["vm:launch"]},
		{"principals": ["full"], "capabilities": ["vm:privileged"]},
		{"principals": ["own"], "capabilities": ["vm:privileged"], "vm_scope": {"owner": "self"}},
		{"principals": ["tagged"], "capabilities": ["vm:privileged"], "vm_scope": {"tags": ["boxes"]}},
		{"principals": ["admin"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	return e
}

// addStopped stores a VM of someone else's, with a snapshot.
func (e quotaEnv) addStopped(t *testing.T, name, runtime string, init, nested bool, tags ...string) *domain.VM {
	t.Helper()
	ctx := context.Background()
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Owner: "someone", Tags: tags,
		Runtime: runtime, Init: init, NestedContainers: nested})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateSnapshot(ctx, vm.ID, "s"); err != nil {
		t.Fatal(err)
	}
	return vm
}

func TestPrivilegedOnEveryPath(t *testing.T) {
	settings := []struct {
		name, defaultRuntime, runtime string
		init, nested                  bool
		needs                         bool
	}{
		{"plain on runc", kata, runc, false, false, false},
		{"init on Kata", runc, kata, true, false, false},
		{"init on Kata by default", kata, "", true, false, false},
		{"init on runc", kata, runc, true, false, true},
		{"init on runc by default", runc, "", true, false, true},
		{"init on a runc shim with kata in its name", kata, "io.kata.runc.v2", true, false, true},
		{"nested containers", runc, kata, false, true, true},
		{"nested containers by default", kata, "", false, true, true},
		{"nested containers and init", runc, kata, true, true, true},
	}
	// allowed says who may take a path for a VM that needs vm:privileged: the
	// new VM is the caller's, an existing one is someone's and tagged "boxes".
	paths := []struct {
		name    string
		allowed map[string]bool
		run     func(e quotaEnv, ctx context.Context, vm *domain.VM) error
	}{
		{"create", map[string]bool{"full": true, "own": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "new", Runtime: vm.Runtime, Init: vm.Init, NestedContainers: vm.NestedContainers})
			return err
		}},
		{"create with tag", map[string]bool{"full": true, "own": true, "tagged": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "new", Tags: []string{"boxes"}, Runtime: vm.Runtime, Init: vm.Init, NestedContainers: vm.NestedContainers})
			return err
		}},
		{"import", map[string]bool{"full": true, "own": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{
				Name: "new", Runtime: vm.Runtime, Init: vm.Init, NestedContainers: vm.NestedContainers}}, 0), false)
			return err
		}},
		{"clone", map[string]bool{"full": true, "own": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", "new")
			return err
		}},
		{"image update", map[string]bool{"full": true, "tagged": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.UpdateImage(ctx, vm.ID, "other")
			return err
		}},
		{"migrate", map[string]bool{"full": true, "tagged": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			_, err := e.svc.MigrateVM(ctx, vm.ID, "", "http://127.0.0.1:0", false)
			if err != nil && !errors.Is(err, domain.ErrForbidden) {
				return nil // allowed, but there is no such host
			}
			return err
		}},
		{"start and stop", map[string]bool{"plain": true, "full": true, "own": true, "tagged": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			return errors.Join(e.svc.StartVM(ctx, vm.ID), e.svc.StopVM(ctx, vm.ID), e.svc.StartVM(ctx, vm.ID))
		}},
		{"restore", map[string]bool{"plain": true, "full": true, "own": true, "tagged": true, "admin": true}, func(e quotaEnv, ctx context.Context, vm *domain.VM) error {
			return e.svc.RestoreSnapshot(ctx, vm.ID, "s")
		}},
	}
	for _, s := range settings {
		for _, path := range paths {
			for _, who := range []string{"plain", "full", "own", "tagged", "admin", ""} {
				t.Run(s.name+"/"+path.name+"/"+who, func(t *testing.T) {
					e := newNestedEnv(t, s.defaultRuntime)
					vm := e.addStopped(t, "box", s.runtime, s.init, s.nested, "boxes")
					ask := *vm
					if path.name == "create" || path.name == "create with tag" || path.name == "import" {
						ask.Runtime = s.runtime // let the path resolve it
					}
					ctx := as(who)
					if who == "" {
						ctx = context.Background() // no policy applies
					}
					// plain has vm:launch without a scope, so the tag is not the obstacle.
					want := !s.needs || who == "" || path.allowed[who]
					err := path.run(e, ctx, &ask)
					if (err == nil) != want || (err != nil && !errors.Is(err, domain.ErrForbidden)) {
						t.Fatalf("err = %v, want allowed = %v", err, want)
					}
					if err != nil {
						if vms, _ := e.counts(t); vms != 1 {
							t.Errorf("a refused request left %d VMs", vms)
						}
					}
				})
			}
		}
	}
}

// Not even a caller with vm:privileged gets nested containers without Kata.
func TestNestedContainersNeedKata(t *testing.T) {
	for _, tc := range []struct{ defaultRuntime, runtime string }{
		{kata, runc}, {runc, ""}, {"", ""}, {kata, "io.kata.runc.v2"}, {kata, "/opt/kata/bin/shim"},
	} {
		for _, who := range []context.Context{as("full"), as("admin"), context.Background()} {
			e := newNestedEnv(t, tc.defaultRuntime)
			if _, err := e.svc.CreateVM(who, domain.CreateVMParams{Name: "new", Runtime: tc.runtime, NestedContainers: true}); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("create on %+v: %v", tc, err)
			}
			if _, err := e.svc.ImportVM(who, archive(t, app.ExportManifest{VM: app.ManifestVM{Runtime: tc.runtime, NestedContainers: true}}, 0), false); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("import on %+v: %v", tc, err)
			}
			if vms, _ := e.counts(t); vms != 0 {
				t.Errorf("%+v left %d VMs", tc, vms)
			}
		}
	}
}

func manifestOf(t *testing.T, export []byte) (m app.ExportManifest) {
	t.Helper()
	zr, err := zstd.NewReader(bytes.NewReader(export))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	if _, err := tr.Next(); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNestedContainersSurvive(t *testing.T) {
	ctx := context.Background()
	for _, on := range []bool{true, false} {
		e := newNestedEnv(t, kata)
		// check compares the record, and what the container was last built with.
		check := func(what, ref string) {
			t.Helper()
			vm, err := e.store.Resolve(ctx, ref)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if vm.NestedContainers != on || e.runtime.lastNested != on {
				t.Errorf("%s: record %v, container %v; want %v", what, vm.NestedContainers, e.runtime.lastNested, on)
			}
			e.runtime.lastNested = !on // the next container has to set it
		}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		vm := e.addStopped(t, "box", "", false, on)
		check("create", "box")

		_, err := e.svc.UpdateImage(ctx, vm.ID, "other")
		must(err)
		check("image update", "box")

		_, err = e.svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/data"})
		must(err)
		must(e.svc.AttachDrive(ctx, "data", vm.ID))
		check("recreate", "box")

		must(e.svc.StartVM(ctx, vm.ID))
		check("start", "box")
		must(e.svc.StopVM(ctx, vm.ID))
		must(e.svc.RestoreSnapshot(ctx, vm.ID, "s"))
		if got := storedNested(t, e, "box"); got != on {
			t.Errorf("after start, stop and restore: %v", got)
		}

		_, err = e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy")
		must(err)
		check("clone", "copy")

		must(e.svc.DetachDrive(ctx, "data")) // the fake storage can't export one
		check("recreate", "box")

		var export bytes.Buffer
		must(e.svc.ExportVM(ctx, "box", false, &export))
		// A reader that does not know the option refuses version 0 instead of
		// importing the VM without it.
		if m := manifestOf(t, export.Bytes()); (m.Version == 0) != on || m.VM.NestedContainers != on {
			t.Errorf("manifest = %+v", m)
		}
		e2 := newNestedEnv(t, kata)
		srv := httptest.NewServer(importHandler(e2.svc))
		_, err = e.svc.MigrateVM(ctx, "box", "", srv.URL, false)
		srv.Close()
		must(err)
		e = e2
		check("migrate", "box")
		must(e.svc.DeleteVM(ctx, "box"))
		_, err = e.svc.ImportVM(ctx, &export, false)
		must(err)
		check("import", "box")
	}
}

func storedNested(t *testing.T, e quotaEnv, ref string) bool {
	t.Helper()
	vm, err := e.store.Resolve(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return vm.NestedContainers
}

func TestManifestVersions(t *testing.T) {
	for _, tc := range []struct {
		version, min int
		ok           bool
	}{{1, 0, true}, {5, 0, true}, {0, 2, true}, {0, 0, false}, {-1, 0, false}, {0, 3, false}, {1, 3, false}} {
		m := app.ExportManifest{Version: tc.version, MinVersion: tc.min, VM: app.ManifestVM{Name: "a", Image: "b"}}
		if err := m.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
