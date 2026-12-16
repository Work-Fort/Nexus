// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveAttachments(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	newVM := func(id string) {
		t.Helper()
		vm := &domain.VM{
			ID: id, Name: id, State: domain.VMStateStopped,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			CreatedAt: time.Now().UTC(),
		}
		if err := store.Create(ctx, vm); err != nil {
			t.Fatalf("Create VM: %v", err)
		}
	}
	newVM("vm-a")
	newVM("vm-b")
	newVM("vm-c")
	d := &domain.Drive{ID: "drv-ro", Name: "tools", SizeBytes: 1 << 20, MountPath: "/s", CreatedAt: time.Now().UTC()}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}

	assertAttachments := func(step string, want ...domain.DriveAttachment) {
		t.Helper()
		got, err := store.ResolveDrive(ctx, d.ID)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if len(got.Attachments) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got.Attachments, want)) {
			t.Fatalf("%s: attachments = %+v, want %+v", step, got.Attachments, want)
		}
	}
	attach := func(vmID string, ro bool) {
		t.Helper()
		if err := store.AttachDrive(ctx, d.ID, vmID, ro); err != nil {
			t.Fatalf("AttachDrive(%s, ro=%v): %v", vmID, ro, err)
		}
	}

	assertAttachments("new drive")
	attach("vm-a", true)
	attach("vm-b", true)
	attach("vm-c", false)
	assertAttachments("attach",
		domain.DriveAttachment{VMID: "vm-a", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-b", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-c"},
	)
	if err := store.AttachDrive(ctx, d.ID, "vm-a", true); err == nil {
		t.Fatal("attaching the same VM twice succeeded")
	}
	if err := store.DetachDrive(ctx, d.ID, "vm-a"); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	if err := store.AttachDrive(ctx, d.ID, "vm-a", false); err == nil {
		t.Fatal("a second writable attachment succeeded")
	}

	byVM, err := store.GetDrivesByVM(ctx, "vm-b")
	if err != nil || len(byVM) != 1 || !byVM[0].ReadOnlyFor("vm-b") || byVM[0].ReadOnlyFor("vm-c") || len(byVM[0].Attachments) != 2 {
		t.Fatalf("GetDrivesByVM = (%+v, %v)", byVM, err)
	}
	all, err := store.ListDrives(ctx)
	if err != nil || len(all) != 1 || len(all[0].Attachments) != 2 {
		t.Fatalf("ListDrives = (%+v, %v)", all, err)
	}

	if err := store.DetachAllDrives(ctx, "vm-b"); err != nil {
		t.Fatalf("DetachAllDrives: %v", err)
	}
	assertAttachments("detach all", domain.DriveAttachment{VMID: "vm-c"})
	if err := store.Delete(ctx, "vm-c"); err != nil {
		t.Fatalf("Delete VM: %v", err)
	}
	assertAttachments("VM deleted")
}

func TestCreateDriveWithAttachments(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	vm := &domain.VM{
		ID: "vm-imp", Name: "imp", State: domain.VMStateStopped,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt: time.Now().UTC(),
	}
	if err := store.Create(ctx, vm); err != nil {
		t.Fatalf("Create VM: %v", err)
	}
	d := &domain.Drive{
		ID: "drv-imp", Name: "imp", SizeBytes: 1, MountPath: "/x", CreatedAt: time.Now().UTC(),
		Attachments: []domain.DriveAttachment{{VMID: vm.ID, ReadOnly: true}},
	}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	got, err := store.GetDrive(ctx, d.ID)
	if err != nil || !reflect.DeepEqual(got.Attachments, d.Attachments) {
		t.Fatalf("GetDrive = (%+v, %v)", got, err)
	}
	if err := store.DeleteDrive(ctx, d.ID); err != nil {
		t.Fatalf("DeleteDrive: %v", err)
	}
}
