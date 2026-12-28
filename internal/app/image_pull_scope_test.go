// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"strings"
	"testing"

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
