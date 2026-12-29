// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func seedDrive(t *testing.T, e quotaEnv, id, owner, vmID string, readOnly bool) {
	t.Helper()
	ctx := context.Background()
	if err := e.store.CreateDrive(ctx, &domain.Drive{
		ID: id, Name: id, Owner: owner, SizeBytes: 1 << 20, MountPath: "/mnt/" + id, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.AttachDrive(ctx, id, vmID, readOnly); err != nil {
		t.Fatal(err)
	}
}

// A drive the new owner could not use refuses the transfer; nothing moves.
func TestSetVMOwnerIncompatibleDrive(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	seedDrive(t, e, "data", "agent-a", "web", false)
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
	if storedOwner(t, e, "web") != "agent-a" {
		t.Fatal("owner changed despite an incompatible drive")
	}
	d, err := e.store.GetDrive(context.Background(), "data")
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != "agent-a" {
		t.Fatalf("drive owner = %q, want it unchanged", d.Owner)
	}
}

// A credential-protected drive bound to the VM stays bound to it, read-only,
// and its owner is not handed to the new VM owner.
func TestSetVMOwnerKeepsBoundSecretsDrive(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	ctx := context.Background()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	seedDrive(t, e, "secrets", "agent-a", "web", true)
	if err := e.store.UpdateDriveCredentialCustody(ctx, "secrets", true, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); err != nil {
		t.Fatal(err)
	}
	d, err := e.store.GetDrive(ctx, "secrets")
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != "agent-a" || !d.CredentialProtected || d.CredentialVMID != "web" || !d.ReadOnlyFor("web") {
		t.Fatalf("drive = %+v, want it unchanged and bound to web", d)
	}
	// agent-b gained no right over the drive itself.
	if _, err := e.svc.GetDrive(auth.WithPrincipal(ctx, auth.Principal{Subject: "agent-b", AuthMethod: "apikey"}), "secrets"); err == nil {
		t.Fatal("new VM owner can read the bound drive's record")
	}
}

// A protected drive attached read-write cannot be kept bound: refused.
func TestSetVMOwnerRefusesUnboundProtectedDrive(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	ctx := context.Background()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	seedDrive(t, e, "secrets", "agent-a", "web", false)
	if err := e.store.UpdateDriveCredentialCustody(ctx, "secrets", true, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
}

// A credential-protected drive bound to no VM is refused, even attached
// read-only to this VM alone: only a binding to this exact VM is kept.
func TestSetVMOwnerRefusesProtectedDriveWithoutBinding(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	ctx := context.Background()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	seedDrive(t, e, "secrets", "agent-a", "web", true)
	if err := e.store.UpdateDriveCredentialCustody(ctx, "secrets", true, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
	if storedOwner(t, e, "web") != "agent-a" {
		t.Fatal("owner changed despite an unbound protected drive")
	}
}
