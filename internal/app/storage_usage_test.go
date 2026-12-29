// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// Drive storage usage is measured on disk (the snapshot group's exclusive bytes, never
// the requested size), follows the drive read rules, and marks what it can't measure.
func TestDriveStorageUsageMeasured(t *testing.T) {
	e, sp := newSpaceEnv(t)
	ctx := context.Background()
	mk := func(name, owner, qgroup string, used uint64) {
		t.Helper()
		d := &domain.Drive{ID: "id-" + name, Name: name, Owner: owner, SizeBytes: 1 << 30,
			MountPath: "/mnt/" + name, CreatedAt: snapClockStart, SnapshotQgroup: qgroup}
		if err := e.store.CreateDrive(ctx, d); err != nil {
			t.Fatal(err)
		}
		e.fs.volumes[name] = true
		if qgroup != "" {
			if err := e.store.SetDriveSnapshotQgroup(ctx, d.ID, qgroup); err != nil {
				t.Fatal(err)
			}
			sp.groups[qgroup] = domain.SnapshotGroupUsage{UsedBytes: used, LimitBytes: 2 << 30}
		}
	}
	mk("mine", "me", "1/id-mine", 5000)
	mk("theirs", "someone", "1/id-theirs", 7000)

	r, err := e.svc.DriveStorageUsage(asCaller("me"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Unmeasured || r.Unavailable || len(r.Drives) != 2 {
		t.Fatalf("reading: %+v", r)
	}
	by := map[string]domain.DriveStorageEntry{}
	for _, d := range r.Drives {
		by[d.Name] = d
	}
	if m := by["mine"]; m.Bytes != 5000 || !m.Readable || !m.Reclaimable {
		t.Fatalf("mine: %+v", m)
	}
	if o := by["theirs"]; o.Bytes != 7000 || o.Readable {
		t.Fatalf("theirs: %+v", o)
	}

	// A drive without a snapshot group on a backend without volume usage: not measured.
	mk("plain", "me", "", 0)
	if r, _ := e.svc.DriveStorageUsage(asCaller("root")); !r.Unmeasured || len(r.Drives) != 2 {
		t.Fatalf("plain drive: %+v", r)
	}
	// A failed measurement: unavailable, never 0.
	delete(sp.groups, "1/id-theirs")
	if r, _ := e.svc.DriveStorageUsage(asCaller("root")); !r.Unavailable || len(r.Drives) != 1 {
		t.Fatalf("failed measurement: %+v", r)
	}
}

// measuringStorage has both the receive-style VolumeUsage and the read-only
// MeasureVolumeUsage; storage usage must use the latter.
type measuringStorage struct {
	*fakeStorage
	measured map[string]uint64
	failing  map[string]error
}

func (s *measuringStorage) VolumeUsage(context.Context, string) (uint64, error) {
	return 0, errors.New("VolumeUsage must not be used for storage usage")
}

func (s *measuringStorage) MeasureVolumeUsage(_ context.Context, name string) (uint64, error) {
	if err := s.failing[name]; err != nil {
		return 0, err
	}
	return s.measured[name], nil
}

// A drive without a snapshot group is measured with MeasureVolumeUsage; a
// failed measurement (such as an unreadable directory with quotas off) marks
// the reading unavailable and leaves the drive out, never counted as 0.
func TestDriveStorageUsageMeasuresVolumes(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	fs := &measuringStorage{fakeStorage: newFakeStorage(),
		measured: map[string]uint64{"pg": 9000}, failing: map[string]error{}}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}, app.WithStorage(store, fs))
	ctx := context.Background()
	for _, name := range []string{"pg", "locked"} {
		d := &domain.Drive{ID: "id-" + name, Name: name, Owner: "me", SizeBytes: 1 << 30,
			MountPath: "/mnt/" + name, CreatedAt: snapClockStart}
		if err := store.CreateDrive(ctx, d); err != nil {
			t.Fatal(err)
		}
		fs.volumes[name] = true
	}
	fs.failing["locked"] = fmt.Errorf("usage of volume locked: %w", os.ErrPermission)

	r, err := svc.DriveStorageUsage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Unavailable || len(r.Drives) != 1 || r.Drives[0].Name != "pg" || r.Drives[0].Bytes != 9000 {
		t.Fatalf("reading: %+v", r)
	}

	delete(fs.failing, "locked")
	fs.measured["locked"] = 4096
	if r, _ := svc.DriveStorageUsage(ctx); r.Unavailable || len(r.Drives) != 2 {
		t.Fatalf("all measured: %+v", r)
	}
}

// quotaCheckingStorage is measuringStorage with a qgroup consistency check.
type quotaCheckingStorage struct {
	*measuringStorage
	inconsistent bool
	err          error
}

func (s *quotaCheckingStorage) QuotaInconsistent(context.Context) (bool, error) {
	return s.inconsistent, s.err
}

// Inconsistent qgroups mark the reading stale and leave every measured drive
// out (never 0 bytes); quotas off measure as usual; a failed check is
// unavailable; consistent qgroups measure as usual.
func TestDriveStorageUsageInconsistentQgroups(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	fs := &quotaCheckingStorage{measuringStorage: &measuringStorage{fakeStorage: newFakeStorage(),
		measured: map[string]uint64{"a": 0, "b": 5 << 30}, failing: map[string]error{}}}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}, app.WithStorage(store, fs))
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		d := &domain.Drive{ID: "id-" + name, Name: name, Owner: "me", SizeBytes: 8 << 30,
			MountPath: "/mnt/" + name, CreatedAt: snapClockStart}
		if err := store.CreateDrive(ctx, d); err != nil {
			t.Fatal(err)
		}
		fs.volumes[name] = true
	}

	fs.inconsistent = true
	if r, _ := svc.DriveStorageUsage(ctx); !r.Stale || r.Unavailable || len(r.Drives) != 0 {
		t.Fatalf("inconsistent: %+v", r)
	}
	fs.inconsistent, fs.err = false, fmt.Errorf("btrfs: %w", domain.ErrQuotaNotEnabled)
	if r, _ := svc.DriveStorageUsage(ctx); r.Stale || r.Unavailable || len(r.Drives) != 2 {
		t.Fatalf("quotas off: %+v", r)
	}
	fs.err = errors.New("read sysfs: boom")
	if r, _ := svc.DriveStorageUsage(ctx); r.Stale || !r.Unavailable || len(r.Drives) != 0 {
		t.Fatalf("check failed: %+v", r)
	}
	fs.err = nil
	if r, _ := svc.DriveStorageUsage(ctx); r.Stale || r.Unavailable || len(r.Drives) != 2 {
		t.Fatalf("consistent: %+v", r)
	}
}
