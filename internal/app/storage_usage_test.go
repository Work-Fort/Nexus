// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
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
