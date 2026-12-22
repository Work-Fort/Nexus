// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveTier(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	vm := &domain.VM{
		ID: "vm-a", Name: "vm-a", State: domain.VMStateStopped,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt: now,
	}
	if err := store.Create(ctx, vm); err != nil {
		t.Fatal(err)
	}
	d := &domain.Drive{ID: "drv-1", Name: "data", SizeBytes: 1 << 20, MountPath: "/d", CreatedAt: now,
		Attachments: []domain.DriveAttachment{{VMID: vm.ID}}}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatal(err)
	}

	// assert checks every read path returns the same tiering state.
	assert := func(id string, tier domain.DriveTier, pinHot bool, at *time.Time) {
		t.Helper()
		check := func(path string, got *domain.Drive, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			sameTime := (got.TierUpdatedAt == nil) == (at == nil) && (at == nil || got.TierUpdatedAt.Equal(*at))
			if got.Tier != tier || got.PinHot != pinHot || !sameTime {
				t.Fatalf("%s: tier %q, pin %v, at %v; want %q, %v, %v",
					path, got.Tier, got.PinHot, got.TierUpdatedAt, tier, pinHot, at)
			}
		}
		got, err := store.GetDrive(ctx, id)
		check("GetDrive", got, err)
		got, err = store.GetDriveByName(ctx, got.Name)
		check("GetDriveByName", got, err)
		got, err = store.ResolveDrive(ctx, id)
		check("ResolveDrive", got, err)
		list, err := store.ListDrives(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range list {
			if l.ID == id {
				found = true
				check("ListDrives", l, nil)
			}
		}
		if !found {
			t.Fatalf("ListDrives: %s missing", id)
		}
	}
	assertByVM := func(tier domain.DriveTier, pinHot bool) {
		t.Helper()
		list, err := store.GetDrivesByVM(ctx, vm.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("GetDrivesByVM = %v, %v", list, err)
		}
		if list[0].Tier != tier || list[0].PinHot != pinHot {
			t.Fatalf("GetDrivesByVM: tier %q, pin %v; want %q, %v", list[0].Tier, list[0].PinHot, tier, pinHot)
		}
	}

	assert(d.ID, domain.DriveTierHot, false, nil)
	assertByVM(domain.DriveTierHot, false)

	at := now.Add(time.Hour)
	for _, tier := range []domain.DriveTier{domain.DriveTierMigratingToCold, domain.DriveTierCold} {
		if err := store.UpdateDriveTier(ctx, d.ID, tier, at); err != nil {
			t.Fatal(err)
		}
		assert(d.ID, tier, false, &at)
	}
	for _, pin := range []bool{true, false, true} {
		if err := store.UpdateDrivePinHot(ctx, d.ID, pin); err != nil {
			t.Fatal(err)
		}
		assert(d.ID, domain.DriveTierCold, pin, &at)
	}
	assertByVM(domain.DriveTierCold, true)

	other := &domain.Drive{ID: "drv-2", Name: "other", SizeBytes: 1, MountPath: "/o", CreatedAt: now,
		Tier: domain.DriveTierCold, PinHot: true, TierUpdatedAt: &at}
	if err := store.CreateDrive(ctx, other); err != nil {
		t.Fatal(err)
	}
	assert(other.ID, domain.DriveTierCold, true, &at)

	if err := store.UpdateDriveTier(ctx, "drv-none", domain.DriveTierCold, at); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("UpdateDriveTier missing = %v, want ErrNotFound", err)
	}
	if err := store.UpdateDrivePinHot(ctx, "drv-none", true); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("UpdateDrivePinHot missing = %v, want ErrNotFound", err)
	}
}
