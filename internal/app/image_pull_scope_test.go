// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// privateRegistry classifies images from one registry host as private.
type privateRegistry string

func (p privateRegistry) PrivateImage(ref string) bool {
	return strings.HasPrefix(ref, string(p)+"/")
}

const imagePullScopePolicy = `{"nexus": [
	{"principals": ["proj-a"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["factory.example/proj-a/*"]}},
	{"principals": ["proj-b"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["factory.example/proj-b/*"]}}
]}`

// A private image that project A already pulled into the node's (warm)
// image cache must not let project B, whose image_scope does not cover it,
// run it; project A keeps running it.
func TestWarmCachePrivateImageNeedsCallerImageScope(t *testing.T) {
	e := newPolicyEnv(t, imagePullScopePolicy)
	e.openGate()
	e.svc.SetImagePullAuthorizer(privateRegistry("factory.example"))
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	img := "factory.example/proj-a/app@sha256:" + strings.Repeat("a", 64)

	if _, err := e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a1", Image: img, Cores: 1}); err != nil {
		t.Fatalf("project A first run: %v", err)
	}
	// The image is now in the node's cache; project B is still refused.
	_, err := e.svc.CreateVM(as("proj-b"), domain.CreateVMParams{Name: "b1", Image: img, Cores: 1})
	wantForbidden(t, "project B on project A's cached image", err)
	if _, err := e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a2", Image: img, Cores: 1}); err != nil {
		t.Fatalf("project A warm-cache run: %v", err)
	}
	// Project B's own private images and public images stay allowed.
	if _, err := e.svc.CreateVM(as("proj-b"), domain.CreateVMParams{Name: "b2", Image: "factory.example/proj-b/app:v1", Cores: 1}); err != nil {
		t.Fatalf("project B own image: %v", err)
	}
	if _, err := e.svc.CreateVM(as("proj-b"), domain.CreateVMParams{Name: "b3", Image: "docker.io/library/alpine:3", Cores: 1}); err != nil {
		t.Fatalf("project B public image: %v", err)
	}
	// The node's own (loopback) calls are not limited.
	if _, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: "l1", Image: img, Cores: 1}); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}

// Updating a stopped VM's image is checked like creating one: project B may
// not swap project A's cached private image into its own VM, while its own
// and public images stay allowed and a refused update changes nothing.
func TestUpdateImagePrivateImageNeedsCallerImageScope(t *testing.T) {
	e := newPolicyEnv(t, imagePullScopePolicy)
	e.openGate()
	e.svc.SetImagePullAuthorizer(privateRegistry("factory.example"))
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	imgA := "factory.example/proj-a/app@sha256:" + strings.Repeat("a", 64)

	if _, err := e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a1", Image: imgA, Cores: 1}); err != nil {
		t.Fatalf("project A first run: %v", err)
	}
	vmB, err := e.svc.CreateVM(as("proj-b"), domain.CreateVMParams{Name: "b1", Image: "docker.io/library/alpine:3", Cores: 1})
	if err != nil {
		t.Fatalf("project B create: %v", err)
	}

	_, err = e.svc.UpdateImage(as("proj-b"), vmB.ID, imgA)
	wantForbidden(t, "project B updating to project A's cached image", err)
	got, err := e.svc.GetVM(context.Background(), vmB.ID)
	if err != nil {
		t.Fatalf("get b1: %v", err)
	}
	if got.Image != "docker.io/library/alpine:3" {
		t.Fatalf("refused update changed the image to %q", got.Image)
	}

	if _, err := e.svc.UpdateImage(as("proj-b"), vmB.ID, "factory.example/proj-b/app:v1"); err != nil {
		t.Fatalf("project B own image: %v", err)
	}
	if _, err := e.svc.UpdateImage(as("proj-b"), vmB.ID, "docker.io/library/alpine:3.21"); err != nil {
		t.Fatalf("project B public image: %v", err)
	}
	// The node's own (loopback) calls are not limited.
	if _, err := e.svc.UpdateImage(e.loopback, vmB.ID, imgA); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}

// Importing an archive is checked like creating a VM: a manifest naming
// project A's cached private image is refused for project B and creates
// nothing, while its own and public images stay allowed.
func TestImportPrivateImageNeedsCallerImageScope(t *testing.T) {
	e := newPolicyEnv(t, imagePullScopePolicy)
	e.openGate()
	e.svc.SetImagePullAuthorizer(privateRegistry("factory.example"))
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	imgA := "factory.example/proj-a/app@sha256:" + strings.Repeat("a", 64)
	if _, err := e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a1", Image: imgA, Cores: 1}); err != nil {
		t.Fatalf("project A first run: %v", err)
	}
	imp := func(ctx context.Context, name, image string) error {
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: name, Image: image}}, 0), false)
		return err
	}

	wantForbidden(t, "project B importing project A's cached image", imp(as("proj-b"), "b1", imgA))
	if _, err := e.svc.GetVM(context.Background(), "b1"); err == nil {
		t.Fatal("refused import created a VM")
	}

	if err := imp(as("proj-b"), "b2", "factory.example/proj-b/app:v1"); err != nil {
		t.Fatalf("project B own image: %v", err)
	}
	if err := imp(as("proj-b"), "b3", "docker.io/library/alpine:3"); err != nil {
		t.Fatalf("project B public image: %v", err)
	}
	if err := imp(as("proj-a"), "a2", imgA); err != nil {
		t.Fatalf("project A own image: %v", err)
	}
	// The node's own (loopback) calls are not limited.
	if err := imp(e.loopback, "l1", imgA); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}

// Cloning a snapshot runs the source VM's image, so it is checked like
// creating a VM: project B may not clone its VM that runs project A's private
// image (put there by the node), while clones of public images stay allowed.
func TestCloneSnapshotPrivateImageNeedsCallerImageScope(t *testing.T) {
	e := newPolicyEnv(t, imagePullScopePolicy)
	e.openGate()
	e.svc.SetImagePullAuthorizer(privateRegistry("factory.example"))
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	imgA := "factory.example/proj-a/app@sha256:" + strings.Repeat("a", 64)
	stored := func(name, owner, image string) *domain.VM {
		t.Helper()
		vm, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: name, Owner: owner, Image: image, Cores: 1})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := e.svc.CreateSnapshot(e.loopback, vm.ID, "s"); err != nil {
			t.Fatalf("snapshot %s: %v", name, err)
		}
		return vm
	}
	foreign := stored("b-foreign", "proj-b", imgA)
	public := stored("b-public", "proj-b", "docker.io/library/alpine:3")
	own := stored("a-own", "proj-a", imgA)

	_, err := e.svc.CloneSnapshot(as("proj-b"), foreign.ID, "s", "b-clone")
	wantForbidden(t, "project B cloning a VM on project A's private image", err)
	if _, err := e.svc.GetVM(context.Background(), "b-clone"); err == nil {
		t.Fatal("refused clone created a VM")
	}

	if _, err := e.svc.CloneSnapshot(as("proj-b"), public.ID, "s", "b-public-clone"); err != nil {
		t.Fatalf("project B public image: %v", err)
	}
	if _, err := e.svc.CloneSnapshot(as("proj-a"), own.ID, "s", "a-clone"); err != nil {
		t.Fatalf("project A own image: %v", err)
	}
	// The node's own (loopback) calls are not limited.
	if _, err := e.svc.CloneSnapshot(e.loopback, foreign.ID, "s", "l-clone"); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}

const privateDefaultDenyPolicy = `{"nexus": [
	{"principals": ["launcher"], "capabilities": ["vm:launch", "image:import"]},
	{"principals": ["proj-a"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["factory.example/proj-a/*"]}},
	{"principals": ["admin"], "capabilities": ["node:admin"]}
]}`

// A remote caller with vm:launch but no image_scope may not run a private
// image on any path, cold or warm cache, while public images stay allowed;
// a covering image_scope, node:admin and loopback may.
func TestPrivateImageDefaultDenyWithoutImageScope(t *testing.T) {
	e := newPolicyEnv(t, privateDefaultDenyPolicy)
	e.openGate()
	e.svc.SetImagePullAuthorizer(privateRegistry("factory.example"))
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	imgA := "factory.example/proj-a/app@sha256:" + strings.Repeat("a", 64)
	imgB := "factory.example/proj-b/app:v1"
	public := "docker.io/library/alpine:3"

	// Cold cache: nobody has pulled imgA yet.
	_, err := e.svc.CreateVM(as("launcher"), domain.CreateVMParams{Name: "l-cold", Image: imgA, Cores: 1})
	wantForbidden(t, "unscoped launcher on a cold private image", err)
	if err != nil && !strings.Contains(err.Error(), "requires a covering image_scope") {
		t.Errorf("unscoped refusal message: %v", err)
	}
	// Warm cache.
	if _, err := e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a1", Image: imgA, Cores: 1}); err != nil {
		t.Fatalf("project A own image: %v", err)
	}
	_, err = e.svc.CreateVM(as("launcher"), domain.CreateVMParams{Name: "l-warm", Image: imgA, Cores: 1})
	wantForbidden(t, "unscoped launcher on a warm private image", err)
	_, err = e.svc.CreateVM(as("proj-a"), domain.CreateVMParams{Name: "a-other", Image: imgB, Cores: 1})
	wantForbidden(t, "project A on a private image outside its scope", err)

	vm, err := e.svc.CreateVM(as("launcher"), domain.CreateVMParams{Name: "l-pub", Image: public, Cores: 1})
	if err != nil {
		t.Fatalf("unscoped launcher public image: %v", err)
	}
	_, err = e.svc.UpdateImage(as("launcher"), vm.ID, imgA)
	wantForbidden(t, "unscoped launcher updating to a private image", err)
	if _, err := e.svc.UpdateImage(as("launcher"), vm.ID, "docker.io/library/alpine:3.21"); err != nil {
		t.Fatalf("unscoped launcher public update: %v", err)
	}

	imp := func(ctx context.Context, name, image string) error {
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: name, Image: image}}, 0), false)
		return err
	}
	wantForbidden(t, "unscoped launcher importing a private image", imp(as("launcher"), "l-imp", imgA))
	if err := imp(as("launcher"), "l-imp-pub", public); err != nil {
		t.Fatalf("unscoped launcher public import: %v", err)
	}

	stored, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: "l-own", Owner: "launcher", Image: imgA, Cores: 1})
	if err != nil {
		t.Fatalf("loopback create: %v", err)
	}
	if _, err := e.svc.CreateSnapshot(e.loopback, stored.ID, "s"); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	_, err = e.svc.CloneSnapshot(as("launcher"), stored.ID, "s", "l-clone")
	wantForbidden(t, "unscoped launcher cloning a private image", err)

	// node:admin without an image_scope and loopback are not limited.
	if _, err := e.svc.CreateVM(as("admin"), domain.CreateVMParams{Name: "adm", Image: imgB, Cores: 1}); err != nil {
		t.Fatalf("admin: %v", err)
	}
	if _, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: "lb", Image: imgB, Cores: 1}); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}
