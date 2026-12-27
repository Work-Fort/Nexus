// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.KeyedStore = (*Store)(nil)

const keyedCols = `caller, owner, operation, idem_key, request_hash, status, kind, resource_id,
	create_revision, revision, ever_used, fenced, created_at`

func scanKeyed(row interface{ Scan(...any) error }) (*domain.KeyedRecord, error) {
	var r domain.KeyedRecord
	var used, fenced int64
	var created string
	if err := row.Scan(&r.Caller, &r.Owner, &r.Operation, &r.Key, &r.RequestHash, &r.Status, &r.Kind,
		&r.ResourceID, &r.CreateRevision, &r.Revision, &used, &fenced, &created); err != nil {
		return nil, err
	}
	r.EverUsed, r.Fenced = used != 0, fenced != 0
	r.CreatedAt, _ = time.Parse(timeFormat, created)
	return &r, nil
}

// ReserveKeyed inserts rec as pending, or returns the record already stored
// under its replay key.
func (s *Store) ReserveKeyed(ctx context.Context, rec *domain.KeyedRecord) (*domain.KeyedRecord, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO keyed_records (`+keyedCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, '', 0, 0, 0, 0, ?) ON CONFLICT DO NOTHING`,
		rec.Caller, rec.Owner, rec.Operation, rec.Key, rec.RequestHash, domain.KeyedPending, rec.Kind,
		rec.CreatedAt.UTC().Format(timeFormat))
	if err != nil {
		return nil, fmt.Errorf("reserve idempotency key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil, nil
	}
	existing, err := scanKeyed(s.db.QueryRowContext(ctx, `SELECT `+keyedCols+` FROM keyed_records
		WHERE caller = ? AND owner = ? AND operation = ? AND idem_key = ?`,
		rec.Caller, rec.Owner, rec.Operation, rec.Key))
	if err != nil {
		return nil, fmt.Errorf("read idempotency key: %w", err)
	}
	return existing, nil
}

// CompleteKeyed records the created resource.
func (s *Store) CompleteKeyed(ctx context.Context, caller, owner, operation, key, resourceID string, revision int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE keyed_records SET status = ?, resource_id = ?, create_revision = ?, revision = ?
		WHERE caller = ? AND owner = ? AND operation = ? AND idem_key = ? AND status = ?`,
		domain.KeyedCreated, resourceID, revision, revision, caller, owner, operation, key, domain.KeyedPending)
	return err
}

// ReleaseKeyed drops a pending reservation.
func (s *Store) ReleaseKeyed(ctx context.Context, caller, owner, operation, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM keyed_records
		WHERE caller = ? AND owner = ? AND operation = ? AND idem_key = ? AND status = ?`,
		caller, owner, operation, key, domain.KeyedPending)
	return err
}

// GetKeyedByResource returns the record that created a resource.
func (s *Store) GetKeyedByResource(ctx context.Context, kind, resourceID string) (*domain.KeyedRecord, error) {
	r, err := scanKeyed(s.db.QueryRowContext(ctx, `SELECT `+keyedCols+` FROM keyed_records
		WHERE kind = ? AND resource_id = ? AND status <> ?`, kind, resourceID, domain.KeyedPending))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("keyed %s %s: %w", kind, resourceID, domain.ErrNotFound)
	}
	return r, err
}

// NoteKeyedResource bumps the revision and, for a use, sets the used mark.
func (s *Store) NoteKeyedResource(ctx context.Context, kind, resourceID string, used bool) error {
	if resourceID == "" {
		return nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE keyed_records SET revision = revision + 1,
		ever_used = CASE WHEN ? = 1 THEN 1 ELSE ever_used END
		WHERE kind = ? AND resource_id = ? AND status = ? AND fenced = 0`,
		boolInt(used), kind, resourceID, domain.KeyedCreated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var fenced int
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM keyed_records
		WHERE kind = ? AND resource_id = ? AND status <> ? AND fenced = 1`, kind, resourceID, domain.KeyedPending).Scan(&fenced)
	if err != nil {
		return err
	}
	if fenced > 0 {
		return fmt.Errorf("%s %s: %w", kind, resourceID, domain.ErrKeyedFenced)
	}
	return nil
}

// FenceKeyedResource checks and fences in one statement.
func (s *Store) FenceKeyedResource(ctx context.Context, kind, resourceID, expectedKey string, expectedRevision int64) (*domain.KeyedRecord, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE keyed_records SET fenced = 1
		WHERE kind = ? AND resource_id = ? AND status = ? AND idem_key = ? AND revision = ? AND ever_used = 0`,
		kind, resourceID, domain.KeyedCreated, expectedKey, expectedRevision)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	rec, err := s.GetKeyedByResource(ctx, kind, resourceID)
	if err != nil {
		return nil, err
	}
	if n == 1 {
		return rec, nil
	}
	return rec, domain.ClassifyKeyedFence(rec, expectedKey, expectedRevision)
}

// UnfenceKeyedResource lifts a fence.
func (s *Store) UnfenceKeyedResource(ctx context.Context, kind, resourceID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE keyed_records SET fenced = 0 WHERE kind = ? AND resource_id = ? AND status = ?`,
		kind, resourceID, domain.KeyedCreated)
	return err
}

// MarkKeyedRemoved records the removal.
func (s *Store) MarkKeyedRemoved(ctx context.Context, kind, resourceID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE keyed_records SET status = ? WHERE kind = ? AND resource_id = ? AND status = ?`,
		domain.KeyedRemoved, kind, resourceID, domain.KeyedCreated)
	return err
}
