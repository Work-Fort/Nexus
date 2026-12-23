// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func newDriveSnapshot(id, driveID, name string, created time.Time) *domain.DriveSnapshot {
	return &domain.DriveSnapshot{
		ID: id, DriveID: driveID, DriveName: "data", NodeID: "node-a",
		Owner: "alice", Tags: []string{"agents", "state"}, SizeBytes: 1 << 30,
		Name: name, Kind: domain.DriveSnapshotManual, CreatedAt: created, CreatedBy: "alice",
	}
}

func snapIDs(snaps []*domain.DriveSnapshot) []string {
	out := []string{}
	for _, s := range snaps {
		out = append(out, s.ID)
	}
	return out
}

func listSnaps(t *testing.T, s Store, f domain.DriveSnapshotFilter) []string {
	t.Helper()
	snaps, err := s.ListDriveSnapshots(context.Background(), f)
	must(t, err)
	return snapIDs(snaps)
}

func testDriveSnapshots(t *testing.T, s Store) {
	ctx := context.Background()
	expires := now.Add(72 * time.Hour)
	full := newDriveSnapshot("ds-1", "drv-1", "first", now)
	full.Kind, full.ScheduleID, full.ExpiresAt, full.ExclusiveBytes = domain.DriveSnapshotScheduled, "sch-1", &expires, 4096
	must(t, s.CreateDriveSnapshot(ctx, full))

	got, err := s.GetDriveSnapshot(ctx, "ds-1")
	must(t, err)
	if !reflect.DeepEqual(got, full) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, full)
	}

	bare := newDriveSnapshot("ds-2", "drv-1", "second", now.Add(time.Minute))
	bare.Tags, bare.Owner = nil, ""
	must(t, s.CreateDriveSnapshot(ctx, bare))
	got, err = s.GetDriveSnapshot(ctx, "ds-2")
	must(t, err)
	if got.Tags != nil || got.ExpiresAt != nil || got.ScheduleID != "" || got.DeletedAt != nil {
		t.Fatalf("empty fields not kept empty: %+v", got)
	}

	// Names are unique per drive among live snapshots only.
	wantErr(t, "duplicate name", s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-3", "drv-1", "first", now)), domain.ErrAlreadyExists)
	must(t, s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-4", "drv-2", "first", now.Add(2*time.Minute))))

	if got := listSnaps(t, s, domain.DriveSnapshotFilter{}); !reflect.DeepEqual(got, []string{"ds-4", "ds-2", "ds-1"}) {
		t.Fatalf("list all = %v", got)
	}
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{DriveID: "drv-1"}); !reflect.DeepEqual(got, []string{"ds-2", "ds-1"}) {
		t.Fatalf("list drv-1 = %v", got)
	}
	if n, err := s.CountDriveSnapshots(ctx, "drv-1"); err != nil || n != 2 {
		t.Fatalf("count drv-1 = %d, %v", n, err)
	}

	// Expiry.
	later := now.Add(240 * time.Hour)
	must(t, s.UpdateDriveSnapshotExpiry(ctx, "ds-2", &later))
	got, _ = s.GetDriveSnapshot(ctx, "ds-2")
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(later) {
		t.Fatalf("expiry = %v, want %v", got.ExpiresAt, later)
	}
	must(t, s.UpdateDriveSnapshotExpiry(ctx, "ds-2", nil))
	got, _ = s.GetDriveSnapshot(ctx, "ds-2")
	if got.ExpiresAt != nil {
		t.Fatalf("expiry not cleared: %v", got.ExpiresAt)
	}
	wantErr(t, "expiry of missing", s.UpdateDriveSnapshotExpiry(ctx, "nope", nil), domain.ErrNotFound)
	_, err = s.GetDriveSnapshot(ctx, "nope")
	wantErr(t, "get missing", err, domain.ErrNotFound)

	// The drive is deleted: its snapshots keep its last name, owner and tags.
	must(t, s.RecordDriveDeleted(ctx, "drv-1", "data-renamed", "bob", []string{"x"}))
	got, _ = s.GetDriveSnapshot(ctx, "ds-1")
	if got.DriveName != "data-renamed" || got.Owner != "bob" || !reflect.DeepEqual(got.Tags, []string{"x"}) {
		t.Fatalf("after drive deletion: %+v", got)
	}
	other, _ := s.GetDriveSnapshot(ctx, "ds-4")
	if other.Owner != "alice" {
		t.Fatalf("another drive's snapshot changed: %+v", other)
	}

	// A record whose snapshot failed is removed outright.
	must(t, s.RemoveDriveSnapshotRecord(ctx, "ds-4"))
	_, err = s.GetDriveSnapshot(ctx, "ds-4")
	wantErr(t, "removed record", err, domain.ErrNotFound)
}

func testDriveSnapshotTombstones(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-1", "drv-1", "a", now)))
	must(t, s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-2", "drv-1", "b", now.Add(time.Second))))

	at := now.Add(time.Hour)
	must(t, s.TombstoneDriveSnapshot(ctx, "ds-1", at, "root", domain.DriveSnapshotDeletedByAdmin))
	wantErr(t, "tombstone twice", s.TombstoneDriveSnapshot(ctx, "ds-1", at, "root", domain.DriveSnapshotDeletedByAdmin), domain.ErrNotFound)
	wantErr(t, "expiry of tombstone", s.UpdateDriveSnapshotExpiry(ctx, "ds-1", nil), domain.ErrNotFound)

	got, err := s.GetDriveSnapshot(ctx, "ds-1")
	must(t, err)
	if !got.Deleted() || !got.DeletedAt.Equal(at) || got.DeletedBy != "root" || got.DeleteReason != domain.DriveSnapshotDeletedByAdmin {
		t.Fatalf("tombstone = %+v", got)
	}
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{}); !reflect.DeepEqual(got, []string{"ds-2"}) {
		t.Fatalf("live = %v", got)
	}
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{Deleted: true, DriveID: "drv-1"}); !reflect.DeepEqual(got, []string{"ds-1"}) {
		t.Fatalf("deleted = %v", got)
	}
	if n, _ := s.CountDriveSnapshots(ctx, "drv-1"); n != 1 {
		t.Fatalf("count = %d, want 1 (tombstones don't count)", n)
	}
	// The name is free again once the snapshot is a tombstone.
	must(t, s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-3", "drv-1", "a", now.Add(2*time.Hour))))

	// Purging removes only tombstones older than the cutoff.
	n, err := s.PurgeDriveSnapshotTombstones(ctx, at)
	must(t, err)
	if n != 0 {
		t.Fatalf("purged %d at the deletion time, want 0", n)
	}
	n, err = s.PurgeDriveSnapshotTombstones(ctx, at.Add(time.Millisecond*10))
	must(t, err)
	if n != 1 {
		t.Fatalf("purged %d, want 1", n)
	}
	_, err = s.GetDriveSnapshot(ctx, "ds-1")
	wantErr(t, "purged", err, domain.ErrNotFound)
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{}); !reflect.DeepEqual(got, []string{"ds-3", "ds-2"}) {
		t.Fatalf("live after purge = %v", got)
	}
}

// testDriveSnapshotSpace covers a drive's snapshot space and group, which
// every way of reading the drive returns, and snapshots' measured exclusive
// bytes.
func testDriveSnapshotSpace(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateDrive(ctx, &domain.Drive{ID: "drv-1", Name: "data", SizeBytes: 1 << 20, MountPath: "/d", CreatedAt: now}))
	got, err := s.GetDrive(ctx, "drv-1")
	must(t, err)
	if got.SnapshotSpaceBytes != 0 || got.SnapshotQgroup != "" {
		t.Fatalf("new drive: snapshot space %d, group %q", got.SnapshotSpaceBytes, got.SnapshotQgroup)
	}
	must(t, s.SetDriveSnapshotSpace(ctx, "drv-1", 3<<30))
	must(t, s.SetDriveSnapshotQgroup(ctx, "drv-1", "1/42"))
	for name, get := range map[string]func() (*domain.Drive, error){
		"GetDrive":       func() (*domain.Drive, error) { return s.GetDrive(ctx, "drv-1") },
		"GetDriveByName": func() (*domain.Drive, error) { return s.GetDriveByName(ctx, "data") },
		"ResolveDrive":   func() (*domain.Drive, error) { return s.ResolveDrive(ctx, "data") },
		"ListDrives": func() (*domain.Drive, error) {
			all, err := s.ListDrives(ctx)
			if err != nil || len(all) != 1 {
				t.Fatalf("ListDrives = %v, %v", all, err)
			}
			return all[0], nil
		},
	} {
		d, err := get()
		must(t, err)
		if d.SnapshotSpaceBytes != 3<<30 || d.SnapshotQgroup != "1/42" {
			t.Errorf("%s: snapshot space %d, group %q", name, d.SnapshotSpaceBytes, d.SnapshotQgroup)
		}
	}
	must(t, s.SetDriveSnapshotSpace(ctx, "drv-1", 0))
	got, err = s.GetDrive(ctx, "drv-1")
	must(t, err)
	if got.SnapshotSpaceBytes != 0 {
		t.Fatalf("snapshot space after reset = %d", got.SnapshotSpaceBytes)
	}
	wantErr(t, "space of a missing drive", s.SetDriveSnapshotSpace(ctx, "nope", 1), domain.ErrNotFound)
	wantErr(t, "group of a missing drive", s.SetDriveSnapshotQgroup(ctx, "nope", "1/1"), domain.ErrNotFound)

	must(t, s.CreateDriveSnapshot(ctx, newDriveSnapshot("ds-1", "drv-1", "first", now)))
	must(t, s.UpdateDriveSnapshotExclusiveBytes(ctx, "ds-1", 8192))
	snap, err := s.GetDriveSnapshot(ctx, "ds-1")
	must(t, err)
	if snap.ExclusiveBytes != 8192 {
		t.Fatalf("exclusive_bytes = %d", snap.ExclusiveBytes)
	}
	// Measuring a deleted or missing snapshot is no error and changes
	// nothing.
	must(t, s.TombstoneDriveSnapshot(ctx, "ds-1", now, "admin", domain.DriveSnapshotDeletedByAdmin))
	must(t, s.UpdateDriveSnapshotExclusiveBytes(ctx, "ds-1", 1))
	must(t, s.UpdateDriveSnapshotExclusiveBytes(ctx, "nope", 1))
	if snap, _ = s.GetDriveSnapshot(ctx, "ds-1"); snap.ExclusiveBytes != 8192 {
		t.Fatalf("tombstone's exclusive_bytes changed to %d", snap.ExclusiveBytes)
	}
}
