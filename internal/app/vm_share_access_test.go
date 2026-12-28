// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// sharePolicy grants restricted shares: alice some entries, ops all of them,
// root everything, and bob only vm:launch. The cluster peer may create VMs,
// as a node's policy lets its peers do.
const sharePolicy = `{
	"nexus": [
		{"principals": ["alice"], "capabilities": ["vm:launch", "host-share:attach"], "limits": {},
		 "share_scope": {"shares": ["accounts/a", "work"]}},
		{"principals": ["ops"], "capabilities": ["vm:launch", "host-share:attach"], "limits": {}},
		{"principals": ["bob"], "capabilities": ["vm:launch"], "limits": {}},
		{"principals": ["root"], "capabilities": ["*"]},
		{"principals": ["peer:192.0.2.10"], "capabilities": ["vm:launch"], "limits": {}}
	]
}`

// newRestrictedShareEnv is shareEnv with accounts and work restricted, under
// sharePolicy.
func newRestrictedShareEnv(t *testing.T) shareEnv {
	t.Helper()
	e := newShareEnv(t)
	shares := e.shares()
	for i := range shares {
		if shares[i].Name == "accounts" || shares[i].Name == "work" {
			shares[i].Restricted = true
		}
	}
	e.configure(shares)
	pe, err := auth.ParsePolicy([]byte(sharePolicy))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	return e
}

func (e shareEnv) vmCount(t *testing.T) int {
	t.Helper()
	vms, err := e.store.List(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return len(vms)
}

// wantNotPermitted checks that err refuses entry with ErrShareNotPermitted,
// naming the entry and not the host's directory.
func (e shareEnv) wantNotPermitted(t *testing.T, err error, entry string) {
	t.Helper()
	if !errors.Is(err, domain.ErrShareNotPermitted) || !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrShareNotPermitted", err)
	}
	if !strings.Contains(err.Error(), `"`+entry+`"`) {
		t.Errorf("error %q does not name %q", err, entry)
	}
	if strings.Contains(err.Error(), e.dir) {
		t.Errorf("error %q names the host path", err)
	}
}

func TestCreateVMRestrictedShares(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		shares  []string
		refused string
	}{
		{"unrestricted share needs no grant", as("bob"), []string{"tools"}, ""},
		{"no grant", as("bob"), []string{"tools", "accounts/a"}, "accounts/a"},
		{"no grant, refused before the host is looked at", as("bob"), []string{"accounts/missing"}, "accounts/missing"},
		{"scoped grant covers the subpath", as("alice"), []string{"accounts/a"}, ""},
		{"scoped grant covers below the subpath", as("alice"), []string{"accounts/a/deep"}, ""},
		{"scoped grant doesn't cover a sibling", as("alice"), []string{"accounts/b"}, "accounts/b"},
		{"scoped grant of the root covers subpaths", as("alice"), []string{"work/x"}, ""},
		{"unscoped grant", as("ops"), []string{"accounts/b", "work"}, ""},
		{"star", as("root"), []string{"accounts/b"}, ""},
		{"local host", context.Background(), []string{"accounts/b"}, ""},
		{"cluster peer", auth.WithPrincipal(context.Background(), peerToken), []string{"accounts/b"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRestrictedShareEnv(t)
			vm, err := e.svc.CreateVM(tc.ctx, domain.CreateVMParams{Name: "vm", Shares: tc.shares})
			if tc.refused != "" {
				e.wantNotPermitted(t, err, tc.refused)
				if n := e.vmCount(t); n != 0 {
					t.Errorf("left %d VMs", n)
				}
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

// A change checks only the entries it adds: a caller without a grant can keep
// and remove restricted shares, but not add one.
func TestChangeSharesChecksOnlyAdded(t *testing.T) {
	e := newRestrictedShareEnv(t)
	vm, err := e.svc.CreateVM(as("ops"), domain.CreateVMParams{Name: "vm", Shares: []string{"accounts/b"}})
	if err != nil {
		t.Fatal(err)
	}
	bob := as("bob")

	if _, err := e.svc.PatchShares(bob, "vm", []string{"tools"}, nil); err != nil {
		t.Fatalf("patch add unrestricted, keep restricted: %v", err)
	}
	e.wantShares(t, vm.ID, "accounts/b", "ca", "tools")
	if _, err := e.svc.UpdateShares(bob, "vm", []string{"accounts/b"}); err != nil {
		t.Fatalf("put keeping restricted: %v", err)
	}
	e.wantShares(t, vm.ID, "accounts/b", "ca")

	_, err = e.svc.PatchShares(bob, "vm", []string{"accounts/a"}, nil)
	e.wantNotPermitted(t, err, "accounts/a")
	_, err = e.svc.UpdateShares(bob, "vm", []string{"accounts/b", "work/x"})
	e.wantNotPermitted(t, err, "work/x")
	_, err = e.svc.PatchShares(bob, "vm", []string{"accounts/a"}, []string{"accounts/b"})
	e.wantNotPermitted(t, err, "accounts/a")
	e.wantShares(t, vm.ID, "accounts/b", "ca")

	if _, err := e.svc.PatchShares(bob, "vm", nil, []string{"accounts/b"}); err != nil {
		t.Fatalf("remove restricted: %v", err)
	}
	e.wantShares(t, vm.ID, "ca")
	// Once removed, putting it back is an addition.
	_, err = e.svc.UpdateShares(bob, "vm", []string{"accounts/b"})
	e.wantNotPermitted(t, err, "accounts/b")

	if _, err := e.svc.PatchShares(as("alice"), "vm", []string{"accounts/a", "work/x"}, nil); err != nil {
		t.Fatalf("alice adds granted entries: %v", err)
	}
	e.wantShares(t, vm.ID, "accounts/a", "ca", "work/x")
}

func TestImportRestrictedShares(t *testing.T) {
	peer := auth.WithPrincipal(context.Background(), peerToken)
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		owner   string
		shares  []string
		start   bool
		refused string
	}{
		{"no grant", as("bob"), "", []string{"accounts/a"}, false, "accounts/a"},
		{"no grant, import and start", as("bob"), "", []string{"accounts/a"}, true, "accounts/a"},
		{"no grant, manifest owner ignored", as("bob"), "alice", []string{"accounts/a"}, false, "accounts/a"},
		{"shares this host lacks are skipped", as("bob"), "", []string{"tools", "elsewhere"}, false, ""},
		{"granted", as("alice"), "", []string{"accounts/a"}, true, ""},
		{"scoped grant doesn't cover a sibling", as("alice"), "", []string{"accounts/b"}, false, "accounts/b"},
		{"peer import for a granted owner", peer, "alice", []string{"accounts/a"}, true, ""},
		{"peer import for an owner without the grant", peer, "bob", []string{"accounts/a"}, false, "accounts/a"},
		{"peer import outside the owner's scope", peer, "alice", []string{"accounts/b"}, true, "accounts/b"},
		{"peer import of an owner-less VM", peer, "", []string{"accounts/b"}, false, ""},
		{"local import", context.Background(), "bob", []string{"accounts/b"}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRestrictedShareEnv(t)
			m := app.ExportManifest{VM: app.ManifestVM{Owner: tc.owner, Shares: tc.shares}}
			res, err := e.svc.ImportAndStartVM(tc.ctx, archive(t, m, 0), false, tc.start)
			if tc.refused != "" {
				e.wantNotPermitted(t, err, tc.refused)
				if n := e.vmCount(t); n != 0 {
					t.Errorf("left %d VMs", n)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range tc.shares {
				if entry != "elsewhere" && !slices.Contains(res.VM.Shares, entry) {
					t.Errorf("shares = %v, want %q", res.VM.Shares, entry)
				}
			}
		})
	}
}
