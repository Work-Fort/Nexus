// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// TestDriveAttachmentConstraintErrors checks that the store maps a second
// writer (as when two writable attaches race past the app check) to
// ErrDriveAttached and a duplicate VM attachment to ErrValidation.
func TestDriveAttachmentConstraintErrors(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must(t, s.Create(ctx, testVM("vm-a", "a")))
	must(t, s.Create(ctx, testVM("vm-b", "b")))
	d := &domain.Drive{ID: "drv-c", Name: "c", SizeBytes: 1 << 20, MountPath: "/c", CreatedAt: now}
	must(t, s.CreateDrive(ctx, d))
	must(t, s.AttachDrive(ctx, d.ID, "vm-a", false))
	if err := s.AttachDrive(ctx, d.ID, "vm-b", false); !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("second writer: err = %v, want ErrDriveAttached", err)
	}
	if err := s.AttachDrive(ctx, d.ID, "vm-a", true); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("same VM twice: err = %v, want ErrValidation", err)
	}
}

// TestCreateDriveWithAttachmentsIsAtomic checks that a failed attachment
// insert leaves no half-made drive behind.
func TestCreateDriveWithAttachmentsIsAtomic(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must(t, s.Create(ctx, testVM("vm-a", "a")))
	must(t, s.Create(ctx, testVM("vm-b", "b")))
	d := &domain.Drive{
		ID: "drv-x", Name: "x", SizeBytes: 1 << 20, MountPath: "/x", CreatedAt: now,
		Attachments: []domain.DriveAttachment{{VMID: "vm-a"}, {VMID: "vm-b"}}, // two writers
	}
	if err := s.CreateDrive(ctx, d); !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("CreateDrive with two writers: err = %v, want ErrDriveAttached", err)
	}
	wantNotFound(t, func() error { _, err := s.GetDrive(ctx, d.ID); return err }())
	d.Attachments = []domain.DriveAttachment{{VMID: "vm-a"}, {VMID: "vm-b", ReadOnly: true}}
	must(t, s.CreateDrive(ctx, d))
}
