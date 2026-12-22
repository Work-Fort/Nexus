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
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// newRootEnv is a VM service whose default image, alpine, runs as root, with
// vm-root-check: enforce.
func newRootEnv(t *testing.T) quotaEnv {
	t.Helper()
	e := newWarnRootEnv(t)
	app.WithRootCheck(domain.RootCheckEnforce)(e.svc)
	return e
}

// newWarnRootEnv is newRootEnv under vm-root-check: warn, the default.
func newWarnRootEnv(t *testing.T) quotaEnv {
	t.Helper()
	e := newNestedEnv(t, kata)
	e.runtime.rootImages = map[string]bool{"alpine": true, "alpine:latest": true}
	return e
}

func (e quotaEnv) lastCreate(t *testing.T) domain.CreateConfig {
	t.Helper()
	e.runtime.mu.Lock()
	defer e.runtime.mu.Unlock()
	if len(e.runtime.createCfgs) == 0 {
		t.Fatal("no container was created")
	}
	return e.runtime.createCfgs[len(e.runtime.createCfgs)-1]
}

func TestContainerUserValidated(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	tooMany := make([]uint32, domain.MaxAdditionalGIDs+1)
	for i := range tooMany {
		tooMany[i] = uint32(i)
	}
	for name, p := range map[string]domain.CreateVMParams{
		"bare uid":           {User: "1000"},
		"named user":         {User: "app:app"},
		"named group":        {User: "1000:app"},
		"negative uid":       {User: "-1:0"},
		"empty gid":          {User: "1000:"},
		"uid out of range":   {User: "4294967296:0"},
		"root without why":   {AllowRoot: true},
		"root, blank why":    {AllowRoot: true, AllowRootReason: "  \t"},
		"why without root":   {AllowRootReason: "needs systemd"},
		"too many groups":    {User: "1000:1000", AdditionalGIDs: tooMany},
		"too many with root": {AllowRoot: true, AllowRootReason: "x", AdditionalGIDs: tooMany},
	} {
		p.Name = "bad"
		if _, err := e.svc.CreateVM(ctx, p); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "imp", User: "1000"}}, 0), false); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("import with a bare uid: err = %v, want ErrValidation", err)
	}
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "imp", AllowRoot: true}}, 0), false); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("import of root without a reason: err = %v, want ErrValidation", err)
	}
	// Duplicates don't count against the bound.
	dups := slices.Repeat([]uint32{44}, domain.MaxAdditionalGIDs+10)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "dups", User: "1000:1000", AdditionalGIDs: append(dups, 105)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vm.AdditionalGIDs, []uint32{44, 105}) {
		t.Errorf("additional gids = %v, want [44 105]", vm.AdditionalGIDs)
	}
}

func TestRootRefusedByDefault(t *testing.T) {
	ctx := context.Background()
	for name, p := range map[string]domain.CreateVMParams{
		"image without USER": {Image: "alpine"},
		"user 0:1000":        {Image: "safe", User: "0:1000"},
		"user 0:0":           {Image: "safe", User: "0:0"},
		"init":               {Image: "alpine", Init: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRootEnv(t)
			p.Name = "box"
			if _, err := e.svc.CreateVM(ctx, p); !errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("err = %v, want ErrForbidden", err)
			}
			if rp := e.lastCreate(t).RootPolicy; rp == nil || rp.Allow {
				t.Errorf("root policy = %+v, want the check on", rp)
			}
			if _, err := e.store.GetByName(ctx, "box"); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("refused VM is stored: %v", err)
			}
			// The name is free again: nothing was left behind.
			p.AllowRoot, p.AllowRootReason = true, "test"
			if _, err := e.svc.CreateVM(ctx, p); err != nil {
				t.Errorf("create after the refusal: %v", err)
			}
		})
	}
}

func TestRootOptIn(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", AllowRoot: true, AllowRootReason: "  runs systemd \n"})
	if err != nil {
		t.Fatal(err)
	}
	if !vm.AllowRoot || vm.AllowRootReason != "runs systemd" {
		t.Errorf("allow root = %v %q, want true and the trimmed reason", vm.AllowRoot, vm.AllowRootReason)
	}
	rp := e.lastCreate(t).RootPolicy
	if rp == nil || !rp.Allow || rp.Reason != "runs systemd" || rp.VMName != "box" {
		t.Errorf("root policy = %+v", rp)
	}
	stored, err := e.store.GetByName(ctx, "box")
	if err != nil {
		t.Fatal(err)
	}
	if !stored.AllowRoot || stored.AllowRootReason != "runs systemd" {
		t.Errorf("stored allow root = %v %q", stored.AllowRoot, stored.AllowRootReason)
	}
}

func TestContainerUserApplied(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", User: "1000:1000", AdditionalGIDs: []uint32{44, 105}}); err != nil {
		t.Fatal(err)
	}
	cfg := e.lastCreate(t)
	if cfg.User != "1000:1000" || !slices.Equal(cfg.AdditionalGIDs, []uint32{44, 105}) {
		t.Errorf("create config user = %q, gids = %v", cfg.User, cfg.AdditionalGIDs)
	}
	if cfg.RootPolicy == nil || cfg.RootPolicy.Allow {
		t.Errorf("root policy = %+v, want the check on", cfg.RootPolicy)
	}
}

func TestContainerUserSurvives(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	want := domain.ContainerUser{User: "1000:2000", AdditionalGIDs: []uint32{44, 105}}
	check := func(what, ref string) {
		t.Helper()
		vm, err := e.store.Resolve(ctx, ref)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if vm.User != want.User || !slices.Equal(vm.AdditionalGIDs, want.AdditionalGIDs) || vm.AllowRoot {
			t.Errorf("%s: stored user %q, gids %v, allow root %v", what, vm.User, vm.AdditionalGIDs, vm.AllowRoot)
		}
		cfg := e.lastCreate(t)
		if cfg.User != want.User || !slices.Equal(cfg.AdditionalGIDs, want.AdditionalGIDs) {
			t.Errorf("%s: container user %q, gids %v", what, cfg.User, cfg.AdditionalGIDs)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", User: want.User, AdditionalGIDs: want.AdditionalGIDs})
	must(err)
	check("create", "box")
	// alpine runs as root, but the VM's own user replaces the image's.
	_, err = e.svc.UpdateImage(ctx, vm.ID, "alpine")
	must(err)
	check("image update", "box")
	e.runtime.mu.Lock()
	checked := e.runtime.checkCfgs[len(e.runtime.checkCfgs)-1]
	e.runtime.mu.Unlock()
	if checked.User != want.User || checked.RootPolicy == nil {
		t.Errorf("image update check: user %q, root policy %+v", checked.User, checked.RootPolicy)
	}

	_, err = e.svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "64Mi", MountPath: "/data"})
	must(err)
	must(e.svc.AttachDrive(ctx, "data", vm.ID))
	check("recreate", "box")
	if rp := e.lastCreate(t).RootPolicy; rp != nil {
		t.Errorf("recreate checks root again: %+v", rp)
	}
	must(e.svc.DetachDriveFromVM(ctx, "data", vm.ID))

	_, err = e.svc.CreateSnapshot(ctx, vm.ID, "s")
	must(err)
	_, err = e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy")
	must(err)
	check("clone", "copy")

	var export bytes.Buffer
	must(e.svc.ExportVM(ctx, "box", false, &export))
	if m := manifestOf(t, export.Bytes()); m.VM.User != want.User || !slices.Equal(m.VM.AdditionalGIDs, want.AdditionalGIDs) {
		t.Errorf("manifest user %q, gids %v", m.VM.User, m.VM.AdditionalGIDs)
	}
	must(e.svc.DeleteVM(ctx, "box"))
	_, err = e.svc.ImportVM(ctx, &export, false)
	must(err)
	check("import", "box")
}

func TestRootOptInSurvives(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", AllowRoot: true, AllowRootReason: "systemd"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateSnapshot(ctx, vm.ID, "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy"); err != nil {
		t.Fatalf("clone of an opted-in VM: %v", err)
	}
	clone, err := e.store.GetByName(ctx, "copy")
	if err != nil {
		t.Fatal(err)
	}
	if !clone.AllowRoot || clone.AllowRootReason != "systemd" {
		t.Errorf("clone allow root = %v %q", clone.AllowRoot, clone.AllowRootReason)
	}
	var export bytes.Buffer
	if err := e.svc.ExportVM(ctx, "box", false, &export); err != nil {
		t.Fatal(err)
	}
	if m := manifestOf(t, export.Bytes()); !m.VM.AllowRoot || m.VM.AllowRootReason != "systemd" {
		t.Errorf("manifest allow root = %v %q", m.VM.AllowRoot, m.VM.AllowRootReason)
	}
	if err := e.svc.DeleteVM(ctx, "box"); err != nil {
		t.Fatal(err)
	}
	imported, err := e.svc.ImportVM(ctx, &export, false)
	if err != nil {
		t.Fatal(err)
	}
	if !imported.VM.AllowRoot || imported.VM.AllowRootReason != "systemd" {
		t.Errorf("imported allow root = %v %q", imported.VM.AllowRoot, imported.VM.AllowRootReason)
	}
	if rp := e.lastCreate(t).RootPolicy; rp == nil || !rp.Allow {
		t.Errorf("import root policy = %+v", rp)
	}
}

func TestRootRefusedOnEveryPath(t *testing.T) {
	ctx := context.Background()
	t.Run("image update keeps the old container", func(t *testing.T) {
		e := newRootEnv(t)
		vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Image: "safe"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.UpdateImage(ctx, vm.ID, "alpine"); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("err = %v, want ErrForbidden", err)
		}
		e.runtime.mu.Lock()
		img, ok := e.runtime.images[vm.ID]
		e.runtime.mu.Unlock()
		if !ok || img != "safe" {
			t.Errorf("container image = %q (exists %v), want the old one kept", img, ok)
		}
		if stored, _ := e.store.Get(ctx, vm.ID); stored == nil || stored.Image != "safe" {
			t.Errorf("stored image changed: %+v", stored)
		}
	})
	t.Run("import", func(t *testing.T) {
		e := newRootEnv(t)
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "imp", Image: "alpine"}}, 0), false)
		if !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("err = %v, want ErrForbidden", err)
		}
		if _, err := e.store.GetByName(ctx, "imp"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("refused import is stored: %v", err)
		}
	})
	t.Run("clone", func(t *testing.T) {
		e := newRootEnv(t)
		vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Image: "safe"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.CreateSnapshot(ctx, vm.ID, "s"); err != nil {
			t.Fatal(err)
		}
		e.runtime.rootImages["safe"] = true // the tag now points at a root image
		if _, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy"); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("err = %v, want ErrForbidden", err)
		}
		if _, err := e.store.GetByName(ctx, "copy"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("refused clone is stored: %v", err)
		}
	})
}

func TestRootNeedsPolicy(t *testing.T) {
	e := newPolicyEnv(t, `{"nexus": [
		{"principals": ["plain"], "capabilities": ["vm:launch"]},
		{"principals": ["rooty"], "capabilities": ["vm:launch"]},
		{"principals": ["rooty"], "capabilities": ["vm:launch"], "limits": {"allow_root": true}}
	]}`)
	e.openGate()
	app.WithRootCheck(domain.RootCheckEnforce)(e.svc)
	e.runtime.rootImages = map[string]bool{"alpine": true}
	p := domain.CreateVMParams{Name: "box", Image: "alpine", AllowRoot: true, AllowRootReason: "systemd"}
	if _, err := e.svc.CreateVM(as("plain"), p); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("plain: err = %v, want ErrForbidden", err)
	}
	e.mustNotExist(t, "box")
	// Without allow_root the plain principal can still run a non-root image.
	if _, err := e.svc.CreateVM(as("plain"), domain.CreateVMParams{Name: "user", Image: "alpine", User: "1000:1000"}); err != nil {
		t.Fatalf("plain with a user: %v", err)
	}
	if _, err := e.svc.CreateVM(as("rooty"), p); err != nil {
		t.Fatalf("rooty: %v", err)
	}
	p.Name = "local"
	if _, err := e.svc.CreateVM(e.loopback, p); err != nil {
		t.Fatalf("loopback: %v", err)
	}
	// Policy or not, root needs the per-VM opt-in.
	if _, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: "plainroot", Image: "alpine"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("loopback without opt-in: err = %v, want ErrForbidden", err)
	}

	limits, matched := mustPolicy(t, `{"nexus": [
		{"principals": ["a"], "capabilities": ["vm:launch"]},
		{"principals": ["a"], "capabilities": ["vm:launch"], "limits": {"allow_root": true}}
	]}`).EffectiveLimits(auth.Principal{Subject: "a"})
	if !matched || !limits.AllowRoot {
		t.Errorf("merged limits allow root = %v (matched %v), want OR'd to true", limits.AllowRoot, matched)
	}
}

func (e quotaEnv) mustNotExist(t *testing.T, name string) {
	t.Helper()
	if _, err := e.store.GetByName(context.Background(), name); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("VM %s exists: %v", name, err)
	}
}

func mustPolicy(t *testing.T, doc string) *auth.PolicyEngine {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

// Under vm-root-check: warn (the default) nothing is refused for being root:
// create and image update run root images, with the check off so the runtime
// logs the warning. Field validation still applies.
func TestRootWarnMode(t *testing.T) {
	ctx := context.Background()
	e := newWarnRootEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box"})
	if err != nil {
		t.Fatalf("create of a root image: %v", err)
	}
	if rp := e.lastCreate(t).RootPolicy; rp == nil || rp.Allow || rp.Enforce || rp.VMName != "box" {
		t.Errorf("create root policy = %+v, want the check on in warn mode", rp)
	}
	safe, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "safe", Image: "safe"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateImage(ctx, safe.ID, "alpine"); err != nil {
		t.Fatalf("image update to a root image: %v", err)
	}
	if rp := e.lastCreate(t).RootPolicy; rp == nil || rp.Allow || rp.Enforce {
		t.Errorf("image update root policy = %+v, want the check on in warn mode", rp)
	}
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", AllowRoot: true}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("allow_root without a reason: err = %v, want ErrValidation", err)
	}
	if vm.AllowRoot {
		t.Errorf("allow root = true, want false")
	}
}

// Under warn, allow_root that the policy does not grant runs, and the
// container is told so it logs the warning.
func TestRootPolicyWarnMode(t *testing.T) {
	e := newPolicyEnv(t, `{"nexus": [
		{"principals": ["plain"], "capabilities": ["vm:launch"]},
		{"principals": ["rooty"], "capabilities": ["vm:launch"], "limits": {"allow_root": true}}
	]}`)
	e.openGate()
	e.runtime.rootImages = map[string]bool{"alpine": true}
	p := domain.CreateVMParams{Name: "box", Image: "alpine", AllowRoot: true, AllowRootReason: "systemd"}
	if _, err := e.svc.CreateVM(as("plain"), p); err != nil {
		t.Fatalf("plain: %v", err)
	}
	if rp := e.lastCreate(t).RootPolicy; rp == nil || !rp.Allow || !rp.PolicyDenied || rp.Enforce {
		t.Errorf("plain root policy = %+v, want allowed with PolicyDenied", rp)
	}
	p.Name = "box2"
	if _, err := e.svc.CreateVM(as("rooty"), p); err != nil {
		t.Fatalf("rooty: %v", err)
	}
	if rp := e.lastCreate(t).RootPolicy; rp == nil || rp.PolicyDenied {
		t.Errorf("rooty root policy = %+v, want no PolicyDenied", rp)
	}
}
