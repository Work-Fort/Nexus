// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"testing"
	"time"
)

func TestDriveSnapshotScheduleRunTimes(t *testing.T) {
	sc := &DriveSnapshotSchedule{Interval: 24 * time.Hour, Offset: 3 * time.Hour, Enabled: true}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for now, want := range map[string]string{
		"2026-12-23T02:59:59Z": "2026-12-22T03:00:00Z",
		"2026-12-23T03:00:00Z": "2026-12-23T03:00:00Z",
		"2026-12-23T23:00:00Z": "2026-12-23T03:00:00Z",
		// Other zones are the same instants: runs are in UTC.
		"2026-12-23T05:30:00+03:00": "2026-12-22T03:00:00Z",
	} {
		if got := sc.RunTimeAtOrBefore(at(now)); !got.Equal(at(want)) {
			t.Errorf("run time at or before %s = %s, want %s", now, got, want)
		}
	}
	if got := sc.NextRunTime(at("2026-12-23T03:00:00Z")); !got.Equal(at("2026-12-24T03:00:00Z")) {
		t.Errorf("next run = %s", got)
	}
	// Before the epoch, too.
	if got := sc.RunTimeAtOrBefore(at("1969-12-31T01:00:00Z")); !got.Equal(at("1969-12-30T03:00:00Z")) {
		t.Errorf("before the epoch = %s", got)
	}

	// A new schedule waits for its first run time; a missed run is caught up
	// once.
	sc.CreatedAt = at("2026-12-23T04:00:00Z")
	if sc.Due(at("2026-12-23T05:00:00Z")) {
		t.Error("due before its first run time")
	}
	if !sc.Due(at("2026-12-24T03:00:00Z")) {
		t.Error("not due at its first run time")
	}
	ran := at("2026-12-24T03:00:10Z")
	sc.LastRunAt = &ran
	if sc.Due(at("2026-12-24T23:00:00Z")) {
		t.Error("due again before the next run time")
	}
	if !sc.Due(at("2026-12-30T12:00:00Z")) {
		t.Error("missed runs not caught up")
	}
	sc.Enabled = false
	if sc.Due(at("2026-12-30T12:00:00Z")) {
		t.Error("a paused schedule is due")
	}
}

func TestDriveSnapshotScheduleMatches(t *testing.T) {
	d := &Drive{ID: "d1", Owner: "alice", Tags: []string{"state"}}
	for _, c := range []struct {
		sc   DriveSnapshotSchedule
		want bool
	}{
		{DriveSnapshotSchedule{DriveID: "d1"}, true},
		{DriveSnapshotSchedule{DriveID: "d2"}, false},
		{DriveSnapshotSchedule{Owner: "alice"}, true},
		{DriveSnapshotSchedule{Owner: "bob"}, false},
		{DriveSnapshotSchedule{Tags: []string{"x", "state"}}, true},
		{DriveSnapshotSchedule{Owner: "bob", Tags: []string{"state"}}, true},
		{DriveSnapshotSchedule{Tags: []string{"x"}}, false},
		{DriveSnapshotSchedule{AllDrives: true}, true},
		{DriveSnapshotSchedule{}, false},
	} {
		if got := c.sc.Matches(d); got != c.want {
			t.Errorf("%+v matches = %v, want %v", c.sc, got, c.want)
		}
	}
	if (&DriveSnapshotSchedule{Owner: "alice"}).Matches(&Drive{}) {
		t.Error("an owner selector matches an unowned drive")
	}
}
