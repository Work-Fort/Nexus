// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A restricted share the new owner isn't granted is refused even under
// host-share-start-check: warn (the default), and the transfer goes through
// once the operator has narrowed the shares while the VM is stopped.
func TestSetVMOwnerRestrictedSharesFailClosed(t *testing.T) {
	e := newRestrictedShareEnv(t)
	ctx := context.Background()
	root := auth.WithPrincipal(ctx, auth.Principal{Subject: "root", AuthMethod: "apikey"})
	if err := e.store.Create(ctx, &domain.VM{
		ID: "web", Name: "web", Owner: "alice", State: domain.VMStateStopped, Image: "img",
		Shares:        []string{"work"},
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.SetVMOwner(root, "web", "bob", "alice")
	e.wantNotPermitted(t, err, "work")
	if vm, _ := e.store.Get(ctx, "web"); vm.Owner != "alice" {
		t.Fatalf("owner = %q after refusal", vm.Owner)
	}
	if _, err := e.svc.UpdateShares(root, "web", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(root, "web", "bob", "alice"); err != nil {
		t.Fatalf("after narrowing: %v", err)
	}
	if vm, _ := e.store.Get(ctx, "web"); vm.Owner != "bob" {
		t.Fatalf("owner = %q, want bob", vm.Owner)
	}
}

// A target granted the share by its own rule gets the VM with it.
func TestSetVMOwnerRestrictedShareGranted(t *testing.T) {
	e := newRestrictedShareEnv(t)
	ctx := context.Background()
	root := auth.WithPrincipal(ctx, auth.Principal{Subject: "root", AuthMethod: "apikey"})
	if err := e.store.Create(ctx, &domain.VM{
		ID: "web", Name: "web", Owner: "alice", State: domain.VMStateStopped, Image: "img",
		Shares:        []string{"work"},
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(root, "web", "ops", "alice"); err != nil {
		t.Fatal(err)
	}
}
