// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.DriveSnapshotScheduleStore = (*Store)(nil)

const driveSnapshotScheduleCols = `id, name, drive_id, owner, tags, all_drives, interval_seconds, offset_seconds,
	keep, max_age_seconds, snapshot_space_bytes, enabled, created_by, created_at, updated_at, last_run_at, last_error`

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CreateDriveSnapshotSchedule stores a new snapshot schedule.
func (s *Store) CreateDriveSnapshotSchedule(ctx context.Context, sc *domain.DriveSnapshotSchedule) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO drive_snapshot_schedules (`+driveSnapshotScheduleCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sc.ID, sc.Name, sc.DriveID, sc.Owner, marshalDriveTags(sc.Tags), boolInt(sc.AllDrives),
		int64(sc.Interval/time.Second), int64(sc.Offset/time.Second), sc.Keep, int64(sc.MaxAge/time.Second),
		int64(sc.SnapshotSpaceBytes), boolInt(sc.Enabled), sc.CreatedBy,
		sc.CreatedAt.UTC().Format(timeFormat), sc.UpdatedAt.UTC().Format(timeFormat),
		nullTime(sc.LastRunAt), sc.LastError)
	return mapUnique(err, "snapshot schedule "+sc.Name)
}

// GetDriveSnapshotSchedule returns a snapshot schedule by ID.
func (s *Store) GetDriveSnapshotSchedule(ctx context.Context, id string) (*domain.DriveSnapshotSchedule, error) {
	return s.getDriveSnapshotSchedule(ctx, `id = ?`, id)
}

// GetDriveSnapshotScheduleByName returns a snapshot schedule by name.
func (s *Store) GetDriveSnapshotScheduleByName(ctx context.Context, name string) (*domain.DriveSnapshotSchedule, error) {
	return s.getDriveSnapshotSchedule(ctx, `name = ?`, name)
}

func (s *Store) getDriveSnapshotSchedule(ctx context.Context, where, arg string) (*domain.DriveSnapshotSchedule, error) {
	sc, err := scanDriveSnapshotSchedule(s.db.QueryRowContext(ctx,
		`SELECT `+driveSnapshotScheduleCols+` FROM drive_snapshot_schedules WHERE `+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("snapshot schedule %s: %w", arg, domain.ErrNotFound)
	}
	return sc, err
}

// ListDriveSnapshotSchedules returns every snapshot schedule, by name.
func (s *Store) ListDriveSnapshotSchedules(ctx context.Context) ([]*domain.DriveSnapshotSchedule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+driveSnapshotScheduleCols+` FROM drive_snapshot_schedules ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list snapshot schedules: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []*domain.DriveSnapshotSchedule
	for rows.Next() {
		sc, err := scanDriveSnapshotSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// UpdateDriveSnapshotSchedule replaces a schedule's settings.
func (s *Store) UpdateDriveSnapshotSchedule(ctx context.Context, sc *domain.DriveSnapshotSchedule) error {
	res, err := s.db.ExecContext(ctx, `UPDATE drive_snapshot_schedules SET name = ?, drive_id = ?, owner = ?, tags = ?,
		all_drives = ?, interval_seconds = ?, offset_seconds = ?, keep = ?, max_age_seconds = ?,
		snapshot_space_bytes = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		sc.Name, sc.DriveID, sc.Owner, marshalDriveTags(sc.Tags), boolInt(sc.AllDrives),
		int64(sc.Interval/time.Second), int64(sc.Offset/time.Second), sc.Keep, int64(sc.MaxAge/time.Second),
		int64(sc.SnapshotSpaceBytes), boolInt(sc.Enabled), sc.UpdatedAt.UTC().Format(timeFormat), sc.ID)
	if err != nil {
		return mapUnique(err, "snapshot schedule "+sc.Name)
	}
	return scheduleRowsAffected(res, sc.ID)
}

// RecordDriveSnapshotScheduleRun records a schedule's last run.
func (s *Store) RecordDriveSnapshotScheduleRun(ctx context.Context, id string, at time.Time, lastError string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE drive_snapshot_schedules SET last_run_at = ?, last_error = ? WHERE id = ?`,
		at.UTC().Format(timeFormat), lastError, id)
	if err != nil {
		return fmt.Errorf("record run of snapshot schedule %s: %w", id, err)
	}
	return scheduleRowsAffected(res, id)
}

// DeleteDriveSnapshotSchedule removes a snapshot schedule.
func (s *Store) DeleteDriveSnapshotSchedule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM drive_snapshot_schedules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete snapshot schedule %s: %w", id, err)
	}
	return scheduleRowsAffected(res, id)
}

// KeepDriveSnapshotsAsManual turns a schedule's live snapshots into manual
// ones.
func (s *Store) KeepDriveSnapshotsAsManual(ctx context.Context, scheduleID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE drive_snapshots
		SET kind = CASE WHEN kind = ? THEN ? ELSE kind END, schedule_id = NULL
		WHERE schedule_id = ? AND deleted_at IS NULL`,
		string(domain.DriveSnapshotScheduled), string(domain.DriveSnapshotManual), scheduleID)
	if err != nil {
		return fmt.Errorf("keep snapshots of schedule %s: %w", scheduleID, err)
	}
	return nil
}

func scheduleRowsAffected(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("snapshot schedule %s: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("snapshot schedule %s: %w", id, domain.ErrNotFound)
	}
	return nil
}

func scanDriveSnapshotSchedule(row scanner) (*domain.DriveSnapshotSchedule, error) {
	var (
		sc                                     domain.DriveSnapshotSchedule
		tagsJSON, createdAt, updatedAt         string
		allDrives, enabled                     int
		intervalSec, offsetSec, maxAgeSec, spc int64
		lastRun                                sql.NullString
	)
	if err := row.Scan(&sc.ID, &sc.Name, &sc.DriveID, &sc.Owner, &tagsJSON, &allDrives, &intervalSec, &offsetSec,
		&sc.Keep, &maxAgeSec, &spc, &enabled, &sc.CreatedBy, &createdAt, &updatedAt, &lastRun, &sc.LastError); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("scan snapshot schedule: %w", err)
	}
	if err := json.Unmarshal([]byte(tagsJSON), &sc.Tags); err != nil {
		return nil, fmt.Errorf("parse tags of snapshot schedule %s: %w", sc.ID, err)
	}
	if len(sc.Tags) == 0 {
		sc.Tags = nil
	}
	sc.AllDrives, sc.Enabled = allDrives != 0, enabled != 0
	sc.Interval, sc.Offset = time.Duration(intervalSec)*time.Second, time.Duration(offsetSec)*time.Second
	sc.MaxAge, sc.SnapshotSpaceBytes = time.Duration(maxAgeSec)*time.Second, uint64(spc)
	var err error
	if sc.CreatedAt, err = time.Parse(timeFormat, createdAt); err != nil {
		return nil, fmt.Errorf("parse created_at of snapshot schedule %s: %w", sc.ID, err)
	}
	if sc.UpdatedAt, err = time.Parse(timeFormat, updatedAt); err != nil {
		return nil, fmt.Errorf("parse updated_at of snapshot schedule %s: %w", sc.ID, err)
	}
	if lastRun.Valid {
		t, err := time.Parse(timeFormat, lastRun.String)
		if err != nil {
			return nil, fmt.Errorf("parse last_run_at of snapshot schedule %s: %w", sc.ID, err)
		}
		sc.LastRunAt = &t
	}
	return &sc, nil
}
