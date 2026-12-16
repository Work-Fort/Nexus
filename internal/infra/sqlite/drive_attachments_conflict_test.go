// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// TestDriveAttachmentConstraintErrors checks that the store maps a second
// writer (as when two writable attaches race past the app check) to
// ErrDriveAttached and a duplicate VM attachment to ErrValidation.
func TestDriveAttachmentConstraintErrors(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"vm-a", "vm-b"} {
		if err := store.Create(ctx, &domain.VM{
			ID: id, Name: id, State: domain.VMStateStopped,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("Create VM: %v", err)
		}
	}
	d := &domain.Drive{ID: "drv-c", Name: "c", SizeBytes: 1 << 20, MountPath: "/c", CreatedAt: time.Now().UTC()}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	if err := store.AttachDrive(ctx, d.ID, "vm-a", false); err != nil {
		t.Fatalf("first writer: %v", err)
	}
	if err := store.AttachDrive(ctx, d.ID, "vm-b", false); !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("second writer: err = %v, want ErrDriveAttached", err)
	}
	if err := store.AttachDrive(ctx, d.ID, "vm-a", true); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("same VM twice: err = %v, want ErrValidation", err)
	}
}

// TestCreateDriveWithAttachmentsIsAtomic checks that a failed attachment
// insert leaves no half-made drive behind.
func TestCreateDriveWithAttachmentsIsAtomic(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"vm-a", "vm-b"} {
		if err := store.Create(ctx, &domain.VM{
			ID: id, Name: id, State: domain.VMStateStopped,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("Create VM: %v", err)
		}
	}
	d := &domain.Drive{
		ID: "drv-x", Name: "x", SizeBytes: 1 << 20, MountPath: "/x", CreatedAt: time.Now().UTC(),
		Attachments: []domain.DriveAttachment{{VMID: "vm-a"}, {VMID: "vm-b"}}, // two writers
	}
	if err := store.CreateDrive(ctx, d); !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("CreateDrive with two writers: err = %v, want ErrDriveAttached", err)
	}
	if _, err := store.GetDrive(ctx, d.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetDrive after failed create: err = %v, want ErrNotFound", err)
	}
	if err := store.CreateDrive(ctx, &domain.Drive{
		ID: "drv-x", Name: "x", SizeBytes: 1 << 20, MountPath: "/x", CreatedAt: time.Now().UTC(),
		Attachments: []domain.DriveAttachment{{VMID: "vm-a"}, {VMID: "vm-b", ReadOnly: true}},
	}); err != nil {
		t.Fatalf("CreateDrive retry: %v", err)
	}
}
