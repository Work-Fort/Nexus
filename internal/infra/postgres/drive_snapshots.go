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

var _ domain.DriveSnapshotStore = (*Store)(nil)

const driveSnapshotCols = `id, drive_id, drive_name, node_id, owner, tags, size_bytes, name, kind, schedule_id,
	created_at, created_by, expires_at, exclusive_bytes, deleted_at, deleted_by, delete_reason`

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

// CreateDriveSnapshot stores a new drive snapshot record.
func (s *Store) CreateDriveSnapshot(ctx context.Context, snap *domain.DriveSnapshot) error {
	var scheduleID sql.NullString
	if snap.ScheduleID != "" {
		scheduleID = sql.NullString{String: snap.ScheduleID, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO drive_snapshots (`+driveSnapshotCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		snap.ID, snap.DriveID, snap.DriveName, snap.NodeID, snap.Owner, marshalDriveTags(snap.Tags),
		int64(snap.SizeBytes), snap.Name, string(snap.Kind), scheduleID,
		snap.CreatedAt.UTC(), snap.CreatedBy, nullTime(snap.ExpiresAt),
		int64(snap.ExclusiveBytes), nullTime(snap.DeletedAt), snap.DeletedBy, string(snap.DeleteReason))
	return mapUnique(err, "drive snapshot "+snap.Name)
}

// GetDriveSnapshot returns a drive snapshot by ID, tombstones included.
func (s *Store) GetDriveSnapshot(ctx context.Context, id string) (*domain.DriveSnapshot, error) {
	snap, err := scanDriveSnapshot(s.db.QueryRowContext(ctx,
		`SELECT `+driveSnapshotCols+` FROM drive_snapshots WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("drive snapshot %s: %w", id, domain.ErrNotFound)
	}
	return snap, err
}

// ListDriveSnapshots returns the matching drive snapshots, newest first.
func (s *Store) ListDriveSnapshots(ctx context.Context, f domain.DriveSnapshotFilter) ([]*domain.DriveSnapshot, error) {
	q := `SELECT ` + driveSnapshotCols + ` FROM drive_snapshots WHERE `
	if f.Deleted {
		q += `deleted_at IS NOT NULL`
	} else {
		q += `deleted_at IS NULL`
	}
	var args []any
	if f.DriveID != "" {
		args = append(args, f.DriveID)
		q += fmt.Sprintf(` AND drive_id = $%d`, len(args))
	}
	if f.ScheduleID != "" {
		args = append(args, f.ScheduleID)
		q += fmt.Sprintf(` AND schedule_id = $%d`, len(args))
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list drive snapshots: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []*domain.DriveSnapshot
	for rows.Next() {
		snap, err := scanDriveSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// CountDriveSnapshots counts a drive's live snapshots.
func (s *Store) CountDriveSnapshots(ctx context.Context, driveID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM drive_snapshots WHERE drive_id = $1 AND deleted_at IS NULL`, driveID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count drive snapshots: %w", err)
	}
	return n, nil
}

// UpdateDriveSnapshotExpiry sets or clears a live snapshot's expiry.
func (s *Store) UpdateDriveSnapshotExpiry(ctx context.Context, id string, expiresAt *time.Time) error {
	return s.updateDriveSnapshot(ctx, id,
		`UPDATE drive_snapshots SET expires_at = $1 WHERE id = $2 AND deleted_at IS NULL`, nullTime(expiresAt), id)
}

// TombstoneDriveSnapshot marks a live snapshot deleted.
func (s *Store) TombstoneDriveSnapshot(ctx context.Context, id string, at time.Time, by string, reason domain.DriveSnapshotDeleteReason) error {
	return s.updateDriveSnapshot(ctx, id,
		`UPDATE drive_snapshots SET deleted_at = $1, deleted_by = $2, delete_reason = $3 WHERE id = $4 AND deleted_at IS NULL`,
		at.UTC(), by, string(reason), id)
}

func (s *Store) updateDriveSnapshot(ctx context.Context, id, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update drive snapshot %s: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("update drive snapshot %s: %w", id, err)
	} else if n == 0 {
		return fmt.Errorf("drive snapshot %s: %w", id, domain.ErrNotFound)
	}
	return nil
}

// UpdateDriveSnapshotExclusiveBytes records a live snapshot's measured
// exclusive bytes. A missing or deleted snapshot is no error.
func (s *Store) UpdateDriveSnapshotExclusiveBytes(ctx context.Context, id string, bytes uint64) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE drive_snapshots SET exclusive_bytes = $1 WHERE id = $2 AND deleted_at IS NULL`, int64(bytes), id); err != nil {
		return fmt.Errorf("update drive snapshot %s: %w", id, err)
	}
	return nil
}

// SetDriveSnapshotSpace sets a drive's own snapshot space (0 = its size).
func (s *Store) SetDriveSnapshotSpace(ctx context.Context, driveID string, bytes uint64) error {
	return s.updateDrive(ctx, driveID, `UPDATE drives SET snapshot_space_bytes = $1 WHERE id = $2`, int64(bytes), driveID)
}

// SetDriveSnapshotQgroup records the level-1 qgroup holding a drive and its
// snapshots.
func (s *Store) SetDriveSnapshotQgroup(ctx context.Context, driveID, qgroup string) error {
	return s.updateDrive(ctx, driveID, `UPDATE drives SET snapshot_qgroup = $1 WHERE id = $2`, qgroup, driveID)
}

// RemoveDriveSnapshotRecord deletes a drive snapshot record outright.
func (s *Store) RemoveDriveSnapshotRecord(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM drive_snapshots WHERE id = $1`, id)
	return err
}

// RecordDriveDeleted copies the deleted drive's name, owner and tags onto its
// snapshots.
func (s *Store) RecordDriveDeleted(ctx context.Context, driveID, driveName, owner string, tags []string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE drive_snapshots SET drive_name = $1, owner = $2, tags = $3 WHERE drive_id = $4`,
		driveName, owner, marshalDriveTags(tags), driveID)
	if err != nil {
		return fmt.Errorf("record drive %s deleted on its snapshots: %w", driveID, err)
	}
	return nil
}

// PurgeDriveSnapshotTombstones removes tombstones deleted before cutoff.
func (s *Store) PurgeDriveSnapshotTombstones(ctx context.Context, cutoff time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM drive_snapshots WHERE deleted_at IS NOT NULL AND deleted_at < $1`, cutoff.UTC())
	if err != nil {
		return 0, fmt.Errorf("purge drive snapshot tombstones: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func scanDriveSnapshot(row scanner) (*domain.DriveSnapshot, error) {
	var (
		snap             domain.DriveSnapshot
		tagsJSON, kind   string
		reason           string
		scheduleID       sql.NullString
		expires, deleted sql.NullTime
		size, exclusive  int64
	)
	if err := row.Scan(&snap.ID, &snap.DriveID, &snap.DriveName, &snap.NodeID, &snap.Owner, &tagsJSON,
		&size, &snap.Name, &kind, &scheduleID, &snap.CreatedAt, &snap.CreatedBy, &expires, &exclusive,
		&deleted, &snap.DeletedBy, &reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("scan drive snapshot: %w", err)
	}
	if err := json.Unmarshal([]byte(tagsJSON), &snap.Tags); err != nil {
		return nil, fmt.Errorf("parse tags of drive snapshot %s: %w", snap.ID, err)
	}
	if len(snap.Tags) == 0 {
		snap.Tags = nil
	}
	snap.CreatedAt = snap.CreatedAt.UTC()
	snap.SizeBytes, snap.ExclusiveBytes = uint64(size), uint64(exclusive)
	snap.Kind, snap.ScheduleID = domain.DriveSnapshotKind(kind), scheduleID.String
	snap.DeleteReason = domain.DriveSnapshotDeleteReason(reason)
	if expires.Valid {
		t := expires.Time.UTC()
		snap.ExpiresAt = &t
	}
	if deleted.Valid {
		t := deleted.Time.UTC()
		snap.DeletedAt = &t
	}
	return &snap, nil
}
