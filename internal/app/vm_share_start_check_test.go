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

// revokedSharePolicy is sharePolicy after alice lost her host-share:attach
// grant.
const revokedSharePolicy = `{
	"nexus": [
		{"principals": ["alice"], "capabilities": ["vm:launch"], "limits": {}},
		{"principals": ["ops"], "capabilities": ["vm:launch", "host-share:attach"], "limits": {}},
		{"principals": ["root"], "capabilities": ["*"]}
	]
}`

// newStartCheckEnv is newRestrictedShareEnv under mode, with a VM alice
// created with accounts/a and an owner-less VM with accounts/b (created from
// the local host, before mode is set: enforce refuses to create it). Both are
// stopped.
func newStartCheckEnv(t *testing.T, mode domain.HostShareStartCheckMode) (e shareEnv, owned, ownerless *domain.VM) {
	t.Helper()
	e = newRestrictedShareEnv(t)
	defer app.WithHostShareStartCheck(mode)(e.svc)
	owned, err := e.svc.CreateVM(as("alice"), domain.CreateVMParams{Name: "owned", Shares: []string{"accounts/a", "tools"}})
	if err != nil {
		t.Fatal(err)
	}
	if owned.Owner != "alice" {
		t.Fatalf("owner = %q, want alice", owned.Owner)
	}
	ownerless, err = e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "ownerless", Shares: []string{"accounts/b"}})
	if err != nil {
		t.Fatal(err)
	}
	if ownerless.Owner != "" {
		t.Fatalf("owner = %q, want none", ownerless.Owner)
	}
	return e, owned, ownerless
}

func (e shareEnv) revokeAlice(t *testing.T) {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(revokedSharePolicy))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
}

func (e shareEnv) noRuntimeStart(t *testing.T) {
	t.Helper()
	for _, op := range e.rt.opOrder {
		if op == "start" || op == "create" || op == "delete" {
			t.Errorf("runtime calls = %v", e.rt.opOrder)
			return
		}
	}
}

// Under enforce, a VM whose owner lost the grant doesn't start, and its
// container isn't rebuilt, on any path; detaching the share makes it usable.
func TestHostShareStartCheckEnforce(t *testing.T) {
	ctx := context.Background()
	e, owned, ownerless := newStartCheckEnv(t, domain.HostShareStartCheckEnforce)

	e.revokeAlice(t)
	e.rt.opOrder = nil
	e.wantNotPermitted(t, e.svc.StartVM(ctx, owned.ID), "accounts/a")
	_, err := e.svc.UpdateImage(ctx, owned.ID, "other")
	e.wantNotPermitted(t, err, "accounts/a")
	// A change that keeps the entry rebuilds the container, which is refused.
	_, err = e.svc.PatchShares(ctx, owned.ID, []string{"work"}, nil)
	e.wantNotPermitted(t, err, "accounts/a")
	// Boot recovery doesn't start it either.
	if _, err := e.svc.UpdateRestartPolicy(ctx, owned.ID, domain.RestartPolicyAlways, domain.RestartStrategyImmediate); err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpdateState(ctx, owned.ID, domain.VMStateRunning, owned.CreatedAt); err != nil {
		t.Fatal(err)
	}
	e.svc.RestoreVMs(ctx)
	e.noRuntimeStart(t)
	got, err := e.store.Get(ctx, owned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != domain.VMStateStopped {
		t.Errorf("state after restore = %s, want stopped", got.State)
	}

	// An owner-less VM is not exempt: nobody holds the grant for it.
	e.wantNotPermitted(t, e.svc.StartVM(ctx, ownerless.ID), "accounts/b")
	// Removing the share, even by a caller without host-share:attach, makes
	// it start.
	if _, err := e.svc.UpdateShares(as("bob"), ownerless.ID, nil); err != nil {
		t.Fatalf("owner-less cleanup: %v", err)
	}
	if err := e.svc.StartVM(ctx, ownerless.ID); err != nil {
		t.Errorf("owner-less start after cleanup: %v", err)
	}

	// Detaching the entry, or restoring the grant, makes it start again.
	if _, err := e.svc.PatchShares(ctx, owned.ID, nil, []string{"accounts/a"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, owned.ID); err != nil {
		t.Errorf("start without it: %v", err)
	}
}

// Restoring the grant lets the VM start again under enforce.
func TestHostShareStartCheckGrantRestored(t *testing.T) {
	ctx := context.Background()
	e, owned, _ := newStartCheckEnv(t, domain.HostShareStartCheckEnforce)
	e.revokeAlice(t)
	e.wantNotPermitted(t, e.svc.StartVM(ctx, owned.ID), "accounts/a")
	pe, err := auth.ParsePolicy([]byte(sharePolicy))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	if err := e.svc.StartVM(ctx, owned.ID); err != nil {
		t.Errorf("start after grant restored: %v", err)
	}
}

// Under warn (the default), the VM starts and each start logs one warning per
// refused entry, naming the VM, owner and entry but not the host path.
func TestHostShareStartCheckWarn(t *testing.T) {
	for name, mode := range map[string]domain.HostShareStartCheckMode{"default": "", "warn": domain.HostShareStartCheckWarn} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e, owned, ownerless := newStartCheckEnv(t, mode)
			e.revokeAlice(t)
			logs := captureLogs(t)

			if err := e.svc.StartVM(ctx, owned.ID); err != nil {
				t.Fatalf("start: %v", err)
			}
			if err := e.svc.StartVM(ctx, ownerless.ID); err != nil {
				t.Fatalf("owner-less start: %v", err)
			}
			out := logs.String()
			if n := strings.Count(out, "host-share-start-check"); n != 1 {
				t.Errorf("got %d warnings, want 1:\n%s", n, out)
			}
			for _, want := range []string{"vm=" + owned.ID, "owner=alice", "share=accounts/a"} {
				if !strings.Contains(out, want) {
					t.Errorf("log lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, e.dir) {
				t.Errorf("log names the host path:\n%s", out)
			}
			if strings.Contains(out, "share=accounts/b") || strings.Contains(out, "share=tools") {
				t.Errorf("log warns about an exempt or unrestricted entry:\n%s", out)
			}

			if err := e.svc.StopVM(ctx, owned.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.UpdateImage(ctx, owned.ID, "other"); err != nil {
				t.Errorf("update image: %v", err)
			}
		})
	}
}

func TestParseHostShareStartCheckMode(t *testing.T) {
	for in, want := range map[string]domain.HostShareStartCheckMode{
		"": domain.HostShareStartCheckWarn, "warn": domain.HostShareStartCheckWarn,
		" Enforce ": domain.HostShareStartCheckEnforce,
	} {
		got, err := domain.ParseHostShareStartCheckMode(in)
		if err != nil || got != want {
			t.Errorf("parse %q = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := domain.ParseHostShareStartCheckMode("refuse"); err == nil {
		t.Error("parse refuse: want an error")
	}
}
