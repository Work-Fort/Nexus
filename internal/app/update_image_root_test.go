// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func boolPtr(b bool) *bool { return &b }

// wantVM checks the stored image and allow_root opt-in of the VM named name.
func (e quotaEnv) wantVM(t *testing.T, name, image string, allowRoot bool, reason string) {
	t.Helper()
	vm, err := e.store.GetByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	if vm.Image != image || vm.AllowRoot != allowRoot || vm.AllowRootReason != reason {
		t.Errorf("stored image %q, allow root %v %q; want %q, %v %q", vm.Image, vm.AllowRoot, vm.AllowRootReason, image, allowRoot, reason)
	}
}

// An image update can set, keep and clear the VM's allow_root opt-in; a
// refused update leaves the VM as it was.
func TestUpdateImageAllowRoot(t *testing.T) {
	ctx := context.Background()
	e := newRootEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Image: "safe"})
	if err != nil {
		t.Fatal(err)
	}
	update := func(image string, opts app.UpdateImageOptions) error {
		t.Helper()
		_, err := e.svc.UpdateImageWithOptions(ctx, vm.ID, image, opts)
		return err
	}

	if err := update("alpine", app.UpdateImageOptions{}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("root image without opt-in: err = %v, want ErrForbidden", err)
	}
	e.wantVM(t, "box", "safe", false, "")
	for name, opts := range map[string]app.UpdateImageOptions{
		"allow_root without a reason":   {AllowRoot: boolPtr(true), AllowRootReason: "  "},
		"reason without allow_root":     {AllowRootReason: "systemd"},
		"reason with allow_root: false": {AllowRoot: boolPtr(false), AllowRootReason: "systemd"},
	} {
		if err := update("alpine", opts); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
	e.wantVM(t, "box", "safe", false, "")

	got, err := e.svc.UpdateImageWithOptions(ctx, vm.ID, "alpine", app.UpdateImageOptions{AllowRoot: boolPtr(true), AllowRootReason: " systemd "})
	if err != nil {
		t.Fatalf("enable with a reason: %v", err)
	}
	if !got.AllowRoot || got.AllowRootReason != "systemd" {
		t.Errorf("returned allow root %v %q", got.AllowRoot, got.AllowRootReason)
	}
	e.wantVM(t, "box", "alpine", true, "systemd")
	if rp := e.lastCreate(t).RootPolicy; rp == nil || !rp.Allow || rp.Reason != "systemd" {
		t.Errorf("enable root policy = %+v", rp)
	}

	// Omitted: the opt-in is kept.
	if err := update("alpine:latest", app.UpdateImageOptions{}); err != nil {
		t.Fatalf("keep: %v", err)
	}
	e.wantVM(t, "box", "alpine:latest", true, "systemd")

	// Clearing it onto a root image is refused and changes nothing.
	if err := update("alpine", app.UpdateImageOptions{AllowRoot: boolPtr(false)}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("clear onto a root image: err = %v, want ErrForbidden", err)
	}
	e.wantVM(t, "box", "alpine:latest", true, "systemd")

	if err := update("safe", app.UpdateImageOptions{AllowRoot: boolPtr(false)}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	e.wantVM(t, "box", "safe", false, "")
}

// Setting allow_root on an image update needs the allow_root policy limit,
// and so does keeping an opt-in on a root image.
func TestUpdateImageAllowRootNeedsPolicy(t *testing.T) {
	const granted = `{"nexus": [
		{"principals": ["plain", "rooty"], "capabilities": ["vm:launch"]},
		{"principals": ["rooty"], "capabilities": ["vm:launch"], "limits": {"allow_root": true}}
	]}`
	e := newPolicyEnv(t, granted)
	e.openGate()
	app.WithRootCheck(domain.RootCheckEnforce)(e.svc)
	e.runtime.rootImages = map[string]bool{"alpine": true, "alpine:latest": true}
	enable := app.UpdateImageOptions{AllowRoot: boolPtr(true), AllowRootReason: "systemd"}

	plain, err := e.svc.CreateVM(as("plain"), domain.CreateVMParams{Name: "plainbox", Image: "safe"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateImageWithOptions(as("plain"), plain.ID, "alpine", enable); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("plain enable: err = %v, want ErrForbidden", err)
	}
	e.wantVM(t, "plainbox", "safe", false, "")

	rooty, err := e.svc.CreateVM(as("rooty"), domain.CreateVMParams{Name: "rootybox", Image: "safe"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateImageWithOptions(as("rooty"), rooty.ID, "alpine", enable); err != nil {
		t.Fatalf("rooty enable: %v", err)
	}
	e.wantVM(t, "rootybox", "alpine", true, "systemd")

	// The grant is withdrawn: the opt-in no longer lets a root image run, but
	// a non-root image does, and the stored opt-in is kept.
	revoked := mustPolicy(t, `{"nexus": [{"principals": ["rooty"], "capabilities": ["vm:launch"]}]}`)
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return revoked }))
	if _, err := e.svc.UpdateImage(as("rooty"), rooty.ID, "alpine:latest"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("root image without the grant: err = %v, want ErrForbidden", err)
	}
	e.wantVM(t, "rootybox", "alpine", true, "systemd")
	if _, err := e.svc.UpdateImage(as("rooty"), rooty.ID, "safe"); err != nil {
		t.Fatalf("non-root image without the grant: %v", err)
	}
	e.wantVM(t, "rootybox", "safe", true, "systemd")
	if rp := e.lastCreate(t).RootPolicy; rp == nil || rp.Allow || !rp.PolicyDenied {
		t.Errorf("revoked root policy = %+v, want no allow, PolicyDenied", rp)
	}

	// Under warn the update runs and the container is told to log it.
	app.WithRootCheck(domain.RootCheckWarn)(e.svc)
	if _, err := e.svc.UpdateImageWithOptions(as("plain"), plain.ID, "alpine", enable); err != nil {
		t.Fatalf("plain enable under warn: %v", err)
	}
	e.wantVM(t, "plainbox", "alpine", true, "systemd")
	if rp := e.lastCreate(t).RootPolicy; rp == nil || !rp.Allow || !rp.PolicyDenied {
		t.Errorf("warn root policy = %+v, want allowed with PolicyDenied", rp)
	}
}
