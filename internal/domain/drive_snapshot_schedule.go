// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"slices"
	"strings"
	"time"
)

// DriveSnapshotSchedule takes snapshots of the drives its selector covers at
// fixed times, and expires the snapshots it took by its retention. Schedules
// are runtime settings kept in the database; the daemon runs them on the
// drives' node. See docs/drive-snapshots-design.md, rules 6 to 8.
type DriveSnapshotSchedule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// The selector: exactly one of DriveID, Owner and/or Tags, or AllDrives.
	DriveID   string   `json:"drive_id,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	AllDrives bool     `json:"all_drives,omitempty"`
	// Runs fall on multiples of Interval since the Unix epoch, plus Offset,
	// in UTC.
	Interval time.Duration `json:"interval"`
	Offset   time.Duration `json:"offset"`
	// Keep is how many of this schedule's newest snapshots each drive keeps.
	Keep int `json:"keep"`
	// MaxAge, when positive, also expires this schedule's snapshots older
	// than it, always keeping each drive's newest one.
	MaxAge time.Duration `json:"max_age,omitempty"`
	// SnapshotSpaceBytes is the snapshot space this schedule asks for each
	// drive it covers; 0 means the drive's size.
	SnapshotSpaceBytes uint64    `json:"snapshot_space_bytes"`
	Enabled            bool      `json:"enabled"`
	CreatedBy          string    `json:"created_by"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	// LastRunAt and LastError describe the last run.
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

// Schedule limits (rule 6).
const (
	MinDriveSnapshotInterval = 15 * time.Minute
	MinDriveSnapshotKeep     = 1
	MaxDriveSnapshotKeep     = 1000
)

// Matches reports whether the schedule's selector covers drive d: the drive
// itself, a drive whose owner matches or that carries one of the tags (as a
// vm_scope matches), or every drive.
func (sc *DriveSnapshotSchedule) Matches(d *Drive) bool {
	switch {
	case sc.AllDrives:
		return true
	case sc.DriveID != "":
		return d.ID == sc.DriveID
	}
	if owner := strings.TrimSpace(sc.Owner); owner != "" && strings.TrimSpace(d.Owner) == owner {
		return true
	}
	return slices.ContainsFunc(d.Tags, func(t string) bool { return slices.Contains(sc.Tags, t) })
}

// RunTimeAtOrBefore returns the latest run time of the schedule that is not
// after now.
func (sc *DriveSnapshotSchedule) RunTimeAtOrBefore(now time.Time) time.Time {
	if sc.Interval <= 0 {
		return time.Time{}
	}
	iv, off := int64(sc.Interval), int64(sc.Offset)
	n := now.UnixNano() - off
	slot := n / iv * iv
	if n < 0 && n%iv != 0 {
		slot -= iv
	}
	return time.Unix(0, slot+off).UTC()
}

// NextRunTime returns the first run time of the schedule after now.
func (sc *DriveSnapshotSchedule) NextRunTime(now time.Time) time.Time {
	return sc.RunTimeAtOrBefore(now).Add(sc.Interval)
}

// Due reports whether a run is due at now: a run time has passed since the
// last run, or, for a schedule that never ran, since it was created. However
// many run times were missed, one run catches up on all of them.
func (sc *DriveSnapshotSchedule) Due(now time.Time) bool {
	if !sc.Enabled {
		return false
	}
	since := sc.CreatedAt
	if sc.LastRunAt != nil {
		since = *sc.LastRunAt
	}
	return sc.RunTimeAtOrBefore(now).After(since)
}

// DriveSnapshotScheduleStore persists snapshot schedules.
type DriveSnapshotScheduleStore interface {
	// CreateDriveSnapshotSchedule stores a new schedule. A schedule with the
	// same name fails with ErrAlreadyExists.
	CreateDriveSnapshotSchedule(ctx context.Context, sc *DriveSnapshotSchedule) error
	// GetDriveSnapshotSchedule returns a schedule by ID, or ErrNotFound.
	GetDriveSnapshotSchedule(ctx context.Context, id string) (*DriveSnapshotSchedule, error)
	// GetDriveSnapshotScheduleByName returns a schedule by name, or
	// ErrNotFound.
	GetDriveSnapshotScheduleByName(ctx context.Context, name string) (*DriveSnapshotSchedule, error)
	// ListDriveSnapshotSchedules returns every schedule, by name.
	ListDriveSnapshotSchedules(ctx context.Context) ([]*DriveSnapshotSchedule, error)
	// UpdateDriveSnapshotSchedule replaces a schedule's settings (name,
	// selector, interval, offset, retention, snapshot space, enabled and
	// updated_at), leaving its run record alone. ErrNotFound if it is
	// missing, ErrAlreadyExists if the new name is taken.
	UpdateDriveSnapshotSchedule(ctx context.Context, sc *DriveSnapshotSchedule) error
	// RecordDriveSnapshotScheduleRun sets a schedule's last_run_at and
	// last_error. ErrNotFound if it is missing.
	RecordDriveSnapshotScheduleRun(ctx context.Context, id string, at time.Time, lastError string) error
	// DeleteDriveSnapshotSchedule removes a schedule. ErrNotFound if it is
	// missing.
	DeleteDriveSnapshotSchedule(ctx context.Context, id string) error
	// KeepDriveSnapshotsAsManual turns the live snapshots a schedule took
	// into manual ones, as its schedule is deleted: scheduled snapshots
	// become manual, and none keeps the schedule's ID.
	KeepDriveSnapshotsAsManual(ctx context.Context, scheduleID string) error
}
