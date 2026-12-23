// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func newSchedule(id, name string) *domain.DriveSnapshotSchedule {
	return &domain.DriveSnapshotSchedule{
		ID: id, Name: name, Owner: "alice", Tags: []string{"agents", "state"},
		Interval: 24 * time.Hour, Offset: 3 * time.Hour, Keep: 7, MaxAge: 30 * 24 * time.Hour,
		SnapshotSpaceBytes: 1 << 30, Enabled: true, CreatedBy: "root", CreatedAt: now, UpdatedAt: now,
	}
}

func testDriveSnapshotSchedules(t *testing.T, s Store) {
	ctx := context.Background()
	full := newSchedule("sch-1", "daily")
	ran := now.Add(time.Hour)
	full.LastRunAt, full.LastError = &ran, "drive x: boom"
	must(t, s.CreateDriveSnapshotSchedule(ctx, full))
	got, err := s.GetDriveSnapshotSchedule(ctx, "sch-1")
	must(t, err)
	if !reflect.DeepEqual(got, full) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, full)
	}
	if got, err = s.GetDriveSnapshotScheduleByName(ctx, "daily"); err != nil || got.ID != "sch-1" {
		t.Fatalf("by name = %+v, %v", got, err)
	}

	bare := &domain.DriveSnapshotSchedule{
		ID: "sch-2", Name: "all", AllDrives: true, Interval: time.Hour, Keep: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	must(t, s.CreateDriveSnapshotSchedule(ctx, bare))
	got, err = s.GetDriveSnapshotSchedule(ctx, "sch-2")
	must(t, err)
	if !reflect.DeepEqual(got, bare) {
		t.Fatalf("bare round trip:\n got %+v\nwant %+v", got, bare)
	}
	wantErr(t, "duplicate name", s.CreateDriveSnapshotSchedule(ctx, newSchedule("sch-3", "daily")), domain.ErrAlreadyExists)
	_, err = s.GetDriveSnapshotSchedule(ctx, "nope")
	wantErr(t, "get missing", err, domain.ErrNotFound)
	_, err = s.GetDriveSnapshotScheduleByName(ctx, "nope")
	wantErr(t, "get missing by name", err, domain.ErrNotFound)

	list, err := s.ListDriveSnapshotSchedules(ctx)
	must(t, err)
	if len(list) != 2 || list[0].Name != "all" || list[1].Name != "daily" {
		t.Fatalf("list = %+v", list)
	}

	// An update replaces the settings but not the run record.
	upd := *full
	upd.Name, upd.Owner, upd.Tags, upd.DriveID = "nightly", "", nil, "drv-1"
	upd.Interval, upd.Offset, upd.Keep, upd.MaxAge, upd.SnapshotSpaceBytes = 12*time.Hour, 0, 3, 0, 0
	upd.Enabled, upd.UpdatedAt = false, now.Add(2*time.Hour)
	upd.LastRunAt, upd.LastError = nil, ""
	must(t, s.UpdateDriveSnapshotSchedule(ctx, &upd))
	got, _ = s.GetDriveSnapshotSchedule(ctx, "sch-1")
	want := upd
	want.LastRunAt, want.LastError = full.LastRunAt, full.LastError
	if !reflect.DeepEqual(got, &want) {
		t.Fatalf("after update:\n got %+v\nwant %+v", got, &want)
	}
	clash := upd
	clash.Name = "all"
	wantErr(t, "rename onto another", s.UpdateDriveSnapshotSchedule(ctx, &clash), domain.ErrAlreadyExists)
	missing := upd
	missing.ID, missing.Name = "nope", "fresh"
	wantErr(t, "update missing", s.UpdateDriveSnapshotSchedule(ctx, &missing), domain.ErrNotFound)

	ran2 := now.Add(3 * time.Hour)
	must(t, s.RecordDriveSnapshotScheduleRun(ctx, "sch-1", ran2, ""))
	got, _ = s.GetDriveSnapshotSchedule(ctx, "sch-1")
	if got.LastRunAt == nil || !got.LastRunAt.Equal(ran2) || got.LastError != "" {
		t.Fatalf("run record = %v %q", got.LastRunAt, got.LastError)
	}
	wantErr(t, "record missing", s.RecordDriveSnapshotScheduleRun(ctx, "nope", ran2, ""), domain.ErrNotFound)

	must(t, s.DeleteDriveSnapshotSchedule(ctx, "sch-1"))
	wantErr(t, "delete twice", s.DeleteDriveSnapshotSchedule(ctx, "sch-1"), domain.ErrNotFound)
	_, err = s.GetDriveSnapshotSchedule(ctx, "sch-1")
	wantErr(t, "get deleted", err, domain.ErrNotFound)
}

func testDriveSnapshotsOfSchedule(t *testing.T, s Store) {
	ctx := context.Background()
	mk := func(id, drive, name string, kind domain.DriveSnapshotKind, sched string, at time.Time) {
		snap := newDriveSnapshot(id, drive, name, at)
		snap.Kind, snap.ScheduleID = kind, sched
		must(t, s.CreateDriveSnapshot(ctx, snap))
	}
	mk("ds-1", "drv-1", "a", domain.DriveSnapshotScheduled, "sch-1", now)
	mk("ds-2", "drv-2", "b", domain.DriveSnapshotScheduled, "sch-1", now.Add(time.Second))
	mk("ds-3", "drv-1", "c", domain.DriveSnapshotPreOffload, "sch-1", now.Add(2*time.Second))
	mk("ds-4", "drv-1", "d", domain.DriveSnapshotScheduled, "sch-2", now.Add(3*time.Second))
	mk("ds-5", "drv-1", "e", domain.DriveSnapshotScheduled, "sch-1", now.Add(4*time.Second))
	must(t, s.TombstoneDriveSnapshot(ctx, "ds-5", now.Add(time.Hour), "daemon", domain.DriveSnapshotDeletedByRetention))

	if got := listSnaps(t, s, domain.DriveSnapshotFilter{ScheduleID: "sch-1"}); !reflect.DeepEqual(got, []string{"ds-3", "ds-2", "ds-1"}) {
		t.Fatalf("sch-1 = %v", got)
	}
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{ScheduleID: "sch-1", DriveID: "drv-1"}); !reflect.DeepEqual(got, []string{"ds-3", "ds-1"}) {
		t.Fatalf("sch-1 drv-1 = %v", got)
	}

	must(t, s.KeepDriveSnapshotsAsManual(ctx, "sch-1"))
	if got := listSnaps(t, s, domain.DriveSnapshotFilter{ScheduleID: "sch-1"}); len(got) != 0 {
		t.Fatalf("sch-1 after keep = %v", got)
	}
	for id, kind := range map[string]domain.DriveSnapshotKind{
		"ds-1": domain.DriveSnapshotManual, "ds-2": domain.DriveSnapshotManual, "ds-3": domain.DriveSnapshotPreOffload,
	} {
		got, err := s.GetDriveSnapshot(ctx, id)
		must(t, err)
		if got.Kind != kind || got.ScheduleID != "" {
			t.Fatalf("%s after keep: kind %s schedule %q", id, got.Kind, got.ScheduleID)
		}
	}
	if got, _ := s.GetDriveSnapshot(ctx, "ds-4"); got.ScheduleID != "sch-2" || got.Kind != domain.DriveSnapshotScheduled {
		t.Fatalf("another schedule's snapshot changed: %+v", got)
	}
	if got, _ := s.GetDriveSnapshot(ctx, "ds-5"); got.ScheduleID != "sch-1" {
		t.Fatalf("a tombstone changed: %+v", got)
	}
}
