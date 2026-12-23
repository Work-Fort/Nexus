// SPDX-License-Identifier: Apache-2.0
package postgres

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

// CreateDriveSnapshotSchedule stores a new snapshot schedule.
func (s *Store) CreateDriveSnapshotSchedule(ctx context.Context, sc *domain.DriveSnapshotSchedule) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO drive_snapshot_schedules (`+driveSnapshotScheduleCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		sc.ID, sc.Name, sc.DriveID, sc.Owner, marshalDriveTags(sc.Tags), sc.AllDrives,
		int64(sc.Interval/time.Second), int64(sc.Offset/time.Second), sc.Keep, int64(sc.MaxAge/time.Second),
		int64(sc.SnapshotSpaceBytes), sc.Enabled, sc.CreatedBy, sc.CreatedAt.UTC(), sc.UpdatedAt.UTC(),
		nullTime(sc.LastRunAt), sc.LastError)
	return mapUnique(err, "snapshot schedule "+sc.Name)
}

// GetDriveSnapshotSchedule returns a snapshot schedule by ID.
func (s *Store) GetDriveSnapshotSchedule(ctx context.Context, id string) (*domain.DriveSnapshotSchedule, error) {
	return s.getDriveSnapshotSchedule(ctx, `id = $1`, id)
}

// GetDriveSnapshotScheduleByName returns a snapshot schedule by name.
func (s *Store) GetDriveSnapshotScheduleByName(ctx context.Context, name string) (*domain.DriveSnapshotSchedule, error) {
	return s.getDriveSnapshotSchedule(ctx, `name = $1`, name)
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
	res, err := s.db.ExecContext(ctx, `UPDATE drive_snapshot_schedules SET name = $1, drive_id = $2, owner = $3,
		tags = $4, all_drives = $5, interval_seconds = $6, offset_seconds = $7, keep = $8, max_age_seconds = $9,
		snapshot_space_bytes = $10, enabled = $11, updated_at = $12 WHERE id = $13`,
		sc.Name, sc.DriveID, sc.Owner, marshalDriveTags(sc.Tags), sc.AllDrives,
		int64(sc.Interval/time.Second), int64(sc.Offset/time.Second), sc.Keep, int64(sc.MaxAge/time.Second),
		int64(sc.SnapshotSpaceBytes), sc.Enabled, sc.UpdatedAt.UTC(), sc.ID)
	if err != nil {
		return mapUnique(err, "snapshot schedule "+sc.Name)
	}
	return scheduleRowsAffected(res, sc.ID)
}

// RecordDriveSnapshotScheduleRun records a schedule's last run.
func (s *Store) RecordDriveSnapshotScheduleRun(ctx context.Context, id string, at time.Time, lastError string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE drive_snapshot_schedules SET last_run_at = $1, last_error = $2 WHERE id = $3`,
		at.UTC(), lastError, id)
	if err != nil {
		return fmt.Errorf("record run of snapshot schedule %s: %w", id, err)
	}
	return scheduleRowsAffected(res, id)
}

// DeleteDriveSnapshotSchedule removes a snapshot schedule.
func (s *Store) DeleteDriveSnapshotSchedule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM drive_snapshot_schedules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete snapshot schedule %s: %w", id, err)
	}
	return scheduleRowsAffected(res, id)
}

// KeepDriveSnapshotsAsManual turns a schedule's live snapshots into manual
// ones.
func (s *Store) KeepDriveSnapshotsAsManual(ctx context.Context, scheduleID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE drive_snapshots
		SET kind = CASE WHEN kind = $1 THEN $2 ELSE kind END, schedule_id = NULL
		WHERE schedule_id = $3 AND deleted_at IS NULL`,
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
		tagsJSON                               string
		intervalSec, offsetSec, maxAgeSec, spc int64
		lastRun                                sql.NullTime
	)
	if err := row.Scan(&sc.ID, &sc.Name, &sc.DriveID, &sc.Owner, &tagsJSON, &sc.AllDrives, &intervalSec, &offsetSec,
		&sc.Keep, &maxAgeSec, &spc, &sc.Enabled, &sc.CreatedBy, &sc.CreatedAt, &sc.UpdatedAt, &lastRun, &sc.LastError); err != nil {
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
	sc.Interval, sc.Offset = time.Duration(intervalSec)*time.Second, time.Duration(offsetSec)*time.Second
	sc.MaxAge, sc.SnapshotSpaceBytes = time.Duration(maxAgeSec)*time.Second, uint64(spc)
	sc.CreatedAt, sc.UpdatedAt = sc.CreatedAt.UTC(), sc.UpdatedAt.UTC()
	if lastRun.Valid {
		t := lastRun.Time.UTC()
		sc.LastRunAt = &t
	}
	return &sc, nil
}
