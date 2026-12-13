// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveReadOnlyIsPerAttachment(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	vm := &domain.VM{
		ID: "vm-ro", Name: "ro", State: domain.VMStateStopped,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt: time.Now().UTC(),
	}
	if err := store.Create(ctx, vm); err != nil {
		t.Fatalf("Create VM: %v", err)
	}
	d := &domain.Drive{ID: "drv-ro", Name: "secrets", SizeBytes: 1 << 20, MountPath: "/s", CreatedAt: time.Now().UTC()}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}

	assertReadOnly := func(step string, want bool) {
		t.Helper()
		got, err := store.ResolveDrive(ctx, d.ID)
		if err != nil || got.ReadOnly != want {
			t.Fatalf("%s: drive = (%+v, %v), want read_only=%v", step, got, err, want)
		}
	}
	attach := func() {
		t.Helper()
		if err := store.AttachDrive(ctx, d.ID, vm.ID, true); err != nil {
			t.Fatalf("AttachDrive: %v", err)
		}
	}

	assertReadOnly("new drive", false)
	attach()
	assertReadOnly("attach", true)
	byVM, err := store.GetDrivesByVM(ctx, vm.ID)
	if err != nil || len(byVM) != 1 || !byVM[0].ReadOnly {
		t.Fatalf("GetDrivesByVM = (%+v, %v)", byVM, err)
	}
	all, err := store.ListDrives(ctx)
	if err != nil || len(all) != 1 || !all[0].ReadOnly {
		t.Fatalf("ListDrives = (%+v, %v)", all, err)
	}
	if err := store.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	assertReadOnly("detach", false)
	attach()
	if err := store.DetachAllDrives(ctx, vm.ID); err != nil {
		t.Fatalf("DetachAllDrives: %v", err)
	}
	assertReadOnly("detach all", false)
}
