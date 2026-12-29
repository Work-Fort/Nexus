// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// aclOnlySharePolicy is a policy in force without nexus rules: no owner's
// host-share grants can be resolved under it.
const aclOnlySharePolicy = `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`

func (e shareEnv) enforce() {
	app.WithHostShareStartCheck(domain.HostShareStartCheckEnforce)(e.svc)
}

func (e shareEnv) setPolicy(t *testing.T, policy string) {
	t.Helper()
	if policy == "" {
		e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return nil }))
		return
	}
	pe, err := auth.ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
}

// wantUnchanged checks a refused change left the VM's shares and container
// alone, and never wrote its shares. Callers reset e.rt.opOrder and
// e.store.shareUpdates before the change.
func (e shareEnv) wantUnchanged(t *testing.T, id string, shares []string) {
	t.Helper()
	if n := e.store.shareUpdates; n != 0 {
		t.Errorf("shares were written %d times", n)
	}
	got, err := e.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Shares, shares) {
		t.Errorf("shares = %v, want %v", got.Shares, shares)
	}
	e.noRuntimeStart(t)
}

// Under enforce, the VM's owner must be allowed every restricted share it is
// created with, whoever creates it, and nothing is created when it isn't.
func TestEnforceCreateVMOwnerShares(t *testing.T) {
	peer := auth.WithPrincipal(context.Background(), peerToken)
	for _, tc := range []struct {
		name    string
		policy  string // "-" keeps sharePolicy, "" is no policy
		ctx     context.Context
		owner   string
		shares  []string
		refused string
	}{
		{"admin for an owner without the grant", "-", as("root"), "bob", []string{"accounts/a"}, "accounts/a"},
		{"admin for an owner outside its scope", "-", as("root"), "alice", []string{"accounts/b"}, "accounts/b"},
		{"admin for an unknown owner", "-", as("root"), "ghost", []string{"tools", "accounts/a"}, "accounts/a"},
		{"admin for a group owner", "-", as("root"), "group:ops", []string{"accounts/a"}, "accounts/a"},
		{"admin for a wildcard owner", "-", as("root"), "*", []string{"accounts/a"}, "accounts/a"},
		{"local host without an owner", "-", context.Background(), "", []string{"accounts/b"}, "accounts/b"},
		{"cluster peer for itself", "-", peer, "", []string{"accounts/b"}, "accounts/b"},
		{"caller without the grant", "-", as("bob"), "", []string{"accounts/a"}, "accounts/a"},
		{"scoped caller outside its scope", "-", as("alice"), "", []string{"accounts/b"}, "accounts/b"},
		{"no policy", "", context.Background(), "", []string{"accounts/a"}, "accounts/a"},
		{"no nexus rules", aclOnlySharePolicy, context.Background(), "alice", []string{"accounts/a"}, "accounts/a"},

		{"admin for a granted owner", "-", as("root"), "alice", []string{"accounts/a"}, ""},
		{"scoped caller inside its scope", "-", as("alice"), "", []string{"accounts/a", "work/x"}, ""},
		{"unscoped grant", "-", as("ops"), "", []string{"accounts/b"}, ""},
		{"local host for a granted owner", "-", context.Background(), "ops", []string{"accounts/b"}, ""},
		{"unrestricted shares need no owner", "-", context.Background(), "", []string{"tools"}, ""},
		{"unrestricted shares for an unknown owner", "-", as("root"), "ghost", []string{"tools"}, ""},
		{"unrestricted shares without a policy", "", context.Background(), "", []string{"tools"}, ""},
		{"unrestricted shares without nexus rules", aclOnlySharePolicy, context.Background(), "", []string{"tools"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRestrictedShareEnv(t)
			if tc.policy != "-" {
				e.setPolicy(t, tc.policy)
			}
			e.enforce()
			e.rt.opOrder = nil
			vm, err := e.svc.CreateVM(tc.ctx, domain.CreateVMParams{Name: "vm", Owner: tc.owner, Shares: tc.shares})
			if tc.refused != "" {
				e.wantNotPermitted(t, err, tc.refused)
				if n := e.vmCount(t); n != 0 {
					t.Errorf("left %d VMs", n)
				}
				e.noRuntimeStart(t)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range tc.shares {
				if !slices.Contains(vm.Shares, entry) {
					t.Errorf("shares = %v, want %q", vm.Shares, entry)
				}
			}
		})
	}
}

// Under enforce, an imported VM's owner must be allowed its restricted
// shares; the owner is the one the VM gets here, not the manifest's alone.
func TestEnforceImportOwnerShares(t *testing.T) {
	peer := auth.WithPrincipal(context.Background(), peerToken)
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		owner   string
		shares  []string
		refused string
	}{
		{"peer for an owner without the grant", peer, "bob", []string{"accounts/a"}, "accounts/a"},
		{"peer for an unknown owner", peer, "ghost", []string{"accounts/a"}, "accounts/a"},
		{"peer for a group owner", peer, "group:ops", []string{"accounts/a"}, "accounts/a"},
		{"peer for a wildcard owner", peer, "*", []string{"accounts/a"}, "accounts/a"},
		{"peer of an owner-less VM", peer, "", []string{"accounts/b"}, "accounts/b"},
		{"local import gets no owner", context.Background(), "ops", []string{"accounts/b"}, "accounts/b"},
		{"caller without the grant", as("bob"), "ops", []string{"accounts/b"}, "accounts/b"},
		{"scoped caller outside its scope", as("alice"), "", []string{"accounts/b"}, "accounts/b"},

		{"peer for a granted owner", peer, "alice", []string{"accounts/a"}, ""},
		{"scoped caller inside its scope", as("alice"), "", []string{"accounts/a"}, ""},
		{"unscoped grant", as("ops"), "", []string{"accounts/b"}, ""},
		{"unrestricted shares without an owner", context.Background(), "", []string{"tools"}, ""},
		{"unrestricted shares for an unknown owner", peer, "ghost", []string{"tools"}, ""},
	} {
		for _, start := range []bool{false, true} {
			name := tc.name
			if start {
				name += ", and start"
			}
			t.Run(name, func(t *testing.T) {
				e := newRestrictedShareEnv(t)
				e.enforce()
				e.rt.opOrder = nil
				m := app.ExportManifest{VM: app.ManifestVM{Owner: tc.owner, Shares: tc.shares}}
				res, err := e.svc.ImportAndStartVM(tc.ctx, archive(t, m, 0), false, start)
				if tc.refused != "" {
					e.wantNotPermitted(t, err, tc.refused)
					if n := e.vmCount(t); n != 0 {
						t.Errorf("left %d VMs", n)
					}
					e.noRuntimeStart(t)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range tc.shares {
					if !slices.Contains(res.VM.Shares, entry) {
						t.Errorf("shares = %v, want %q", res.VM.Shares, entry)
					}
				}
			})
		}
	}
}

// Under enforce, a change of shares that leaves a restricted share the owner
// may not have is refused before it is stored or the container is rebuilt,
// whoever asks; the caller check of added shares still applies too.
func TestEnforceChangeSharesOwner(t *testing.T) {
	ctx := context.Background()
	e := newRestrictedShareEnv(t)
	e.enforce()
	bobs, err := e.svc.CreateVM(as("bob"), domain.CreateVMParams{Name: "bobs", Shares: []string{"tools"}})
	if err != nil {
		t.Fatal(err)
	}
	alices, err := e.svc.CreateVM(as("alice"), domain.CreateVMParams{Name: "alices", Shares: []string{"tools"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ca", "tools"}
	e.wantShares(t, bobs.ID, want...)

	for _, c := range []struct {
		name   string
		caller context.Context
		vm     string
		put    bool
		shares []string
		entry  string
	}{
		{"admin patch for an owner without the grant", as("root"), bobs.ID, false, []string{"accounts/a"}, "accounts/a"},
		{"admin put for an owner without the grant", as("root"), bobs.ID, true, []string{"tools", "accounts/a"}, "accounts/a"},
		{"unscoped caller for an owner without the grant", as("ops"), bobs.ID, false, []string{"work"}, "work"},
		{"local host for an owner without the grant", ctx, bobs.ID, true, []string{"accounts/b"}, "accounts/b"},
		{"admin patch outside the owner's scope", as("root"), alices.ID, false, []string{"accounts/b"}, "accounts/b"},
		{"admin put outside the owner's scope", as("root"), alices.ID, true, []string{"accounts/a", "accounts/b"}, "accounts/b"},
		{"caller without the grant for a granted owner", as("bob"), alices.ID, false, []string{"accounts/a"}, "accounts/a"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.rt.opOrder, e.store.shareUpdates = nil, 0
			if c.put {
				_, err = e.svc.UpdateShares(c.caller, c.vm, c.shares)
			} else {
				_, err = e.svc.PatchShares(c.caller, c.vm, c.shares, nil)
			}
			e.wantNotPermitted(t, err, c.entry)
			e.wantUnchanged(t, c.vm, want)
		})
	}

	if _, err := e.svc.PatchShares(as("root"), alices.ID, []string{"accounts/a"}, nil); err != nil {
		t.Fatalf("admin adds a share the owner has: %v", err)
	}
	if _, err := e.svc.UpdateShares(as("alice"), alices.ID, []string{"accounts/a", "work/x"}); err != nil {
		t.Fatalf("owner puts shares it has: %v", err)
	}
	e.wantShares(t, alices.ID, "accounts/a", "ca", "work/x")
}

// Under enforce a stopped VM that carries shares its owner may not have
// can always be cleaned up, also by a caller without host-share:attach:
// removing every refused share passes and unblocks the start, while a change
// that keeps one of them is refused without touching the VM.
func TestEnforceCleanupDeniedShares(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (e shareEnv, owned, ownerless *domain.VM) {
		e = newRestrictedShareEnv(t)
		var err error
		owned, err = e.svc.CreateVM(as("alice"), domain.CreateVMParams{Name: "owned", Shares: []string{"accounts/a", "work/x"}})
		if err != nil {
			t.Fatal(err)
		}
		ownerless, err = e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "ownerless", Shares: []string{"accounts/a", "work"}})
		if err != nil {
			t.Fatal(err)
		}
		e.enforce()
		return e, owned, ownerless
	}
	denials := map[string]func(t *testing.T, e shareEnv){
		"revoked":        func(t *testing.T, e shareEnv) { e.revokeAlice(t) },
		"no policy":      func(t *testing.T, e shareEnv) { e.setPolicy(t, "") },
		"no nexus rules": func(t *testing.T, e shareEnv) { e.setPolicy(t, aclOnlySharePolicy) },
		"owner-less":     func(t *testing.T, e shareEnv) {},
	}
	cleanups := map[string]func(e shareEnv, ref string) error{
		"put none": func(e shareEnv, ref string) error { _, err := e.svc.UpdateShares(as("bob"), ref, nil); return err },
		"put unrestricted": func(e shareEnv, ref string) error {
			_, err := e.svc.UpdateShares(as("bob"), ref, []string{"tools"})
			return err
		},
		"patch remove": func(e shareEnv, ref string) error {
			cur, err := e.store.Get(context.Background(), ref)
			if err != nil {
				return err
			}
			var restricted []string
			for _, s := range cur.Shares {
				if s != "ca" {
					restricted = append(restricted, s)
				}
			}
			_, err = e.svc.PatchShares(as("bob"), ref, nil, restricted)
			return err
		},
	}
	for dname, deny := range denials {
		for cname, cleanup := range cleanups {
			t.Run(dname+"/"+cname, func(t *testing.T) {
				e, owned, ownerless := setup(t)
				deny(t, e)
				vm := owned
				first, second := "accounts/a", "work/x"
				if dname == "owner-less" {
					vm, second = ownerless, "work"
				}
				shares := []string{"accounts/a", "ca", second}

				e.rt.opOrder, e.store.shareUpdates = nil, 0
				e.wantNotPermitted(t, e.svc.StartVM(ctx, vm.ID), first)
				_, err := e.svc.UpdateImage(ctx, vm.ID, "other")
				e.wantNotPermitted(t, err, first)
				// Keeping either refused share is refused.
				_, err = e.svc.PatchShares(ctx, vm.ID, nil, []string{first})
				e.wantNotPermitted(t, err, second)
				_, err = e.svc.PatchShares(ctx, vm.ID, []string{"tools"}, nil)
				e.wantNotPermitted(t, err, first)
				_, err = e.svc.UpdateShares(ctx, vm.ID, []string{"tools", second})
				e.wantNotPermitted(t, err, second)
				e.wantUnchanged(t, vm.ID, shares)

				if err := cleanup(e, vm.ID); err != nil {
					t.Fatalf("cleanup: %v", err)
				}
				got, err := e.store.Get(ctx, vm.ID)
				if err != nil {
					t.Fatal(err)
				}
				if slices.Contains(got.Shares, first) || slices.Contains(got.Shares, second) {
					t.Errorf("shares after cleanup = %v", got.Shares)
				}
				if err := e.svc.StartVM(ctx, vm.ID); err != nil {
					t.Errorf("start after cleanup: %v", err)
				}
			})
		}
	}
}

// Under enforce, boot recovery doesn't start a VM whose restricted shares
// nobody holds the grant for, but starts one with only unrestricted shares.
func TestEnforceRestoreOwnerless(t *testing.T) {
	ctx := context.Background()
	e := newRestrictedShareEnv(t)
	denied, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "denied", Shares: []string{"accounts/b"}})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "plain", Shares: []string{"tools"}})
	if err != nil {
		t.Fatal(err)
	}
	e.enforce()
	for _, vm := range []*domain.VM{denied, plain} {
		if _, err := e.svc.UpdateRestartPolicy(ctx, vm.ID, domain.RestartPolicyAlways, domain.RestartStrategyImmediate); err != nil {
			t.Fatal(err)
		}
		if err := e.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, vm.CreatedAt); err != nil {
			t.Fatal(err)
		}
	}
	e.svc.RestoreVMs(ctx)
	for id, want := range map[string]domain.VMState{denied.ID: domain.VMStateStopped, plain.ID: domain.VMStateRunning} {
		got, err := e.store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != want {
			t.Errorf("%s state after restore = %s, want %s", got.Name, got.State, want)
		}
	}
}
