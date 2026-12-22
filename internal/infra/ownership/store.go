// SPDX-License-Identifier: Apache-2.0

// Package ownership stores a node's local VM ownership holds and its cluster proposal outbox in a
// small SQLite file that syncs every write to disk before it returns.
package ownership

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS vm_holds (
	vm_id      TEXT PRIMARY KEY,
	state      TEXT NOT NULL,
	move_id    TEXT NOT NULL DEFAULT '',
	epoch      INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_outbox (
	key      TEXT PRIMARY KEY,
	seq      INTEGER NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	next_at  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS outbox_seq (
	id  INTEGER PRIMARY KEY CHECK (id = 1),
	seq INTEGER NOT NULL
);`

// Store implements domain.OwnershipStore and domain.OutboxStore.
type Store struct {
	db *sql.DB
}

var (
	_ domain.OwnershipStore = (*Store)(nil)
	_ domain.OutboxStore    = (*Store)(nil)
)

// Open opens (creating if needed) the store at path; ":memory:" keeps it in memory for tests.
// Every commit is synced to disk (synchronous=FULL) before it returns.
func Open(path string) (*Store, error) {
	dsn := ":memory:"
	if path != ":memory:" && path != "" {
		dsn = "file:" + (&url.URL{Path: path}).EscapedPath() +
			"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open ownership store: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init ownership store: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

// GetHold returns the hold of vmID.
func (s *Store) GetHold(ctx context.Context, vmID string) (domain.OwnershipHold, bool, error) {
	var h domain.OwnershipHold
	var state string
	var epoch, updated int64
	err := s.db.QueryRowContext(ctx, `SELECT vm_id, state, move_id, epoch, updated_at FROM vm_holds WHERE vm_id = ?`, vmID).
		Scan(&h.VMID, &state, &h.MoveID, &epoch, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.OwnershipHold{}, false, nil
	}
	if err != nil {
		return domain.OwnershipHold{}, false, err
	}
	h.State, h.Epoch, h.UpdatedAt = domain.OwnershipState(state), uint64(epoch), time.UnixMilli(updated).UTC()
	return h, true, nil
}

// PutHold writes h, synced to disk before it returns.
func (s *Store) PutHold(ctx context.Context, h domain.OwnershipHold) error {
	if h.VMID == "" || h.State == "" {
		return fmt.Errorf("hold needs a vm id and a state: %w", domain.ErrValidation)
	}
	ts := h.UpdatedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vm_holds(vm_id, state, move_id, epoch, updated_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(vm_id) DO UPDATE SET state=excluded.state, move_id=excluded.move_id, epoch=excluded.epoch, updated_at=excluded.updated_at`,
		h.VMID, string(h.State), h.MoveID, int64(h.Epoch), ts.UnixMilli())
	return err
}

// DeleteHold removes the hold of vmID.
func (s *Store) DeleteHold(ctx context.Context, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vm_holds WHERE vm_id = ?`, vmID)
	return err
}

// ListHolds returns every hold, by VM ID.
func (s *Store) ListHolds(ctx context.Context) ([]domain.OwnershipHold, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT vm_id, state, move_id, epoch, updated_at FROM vm_holds ORDER BY vm_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.OwnershipHold
	for rows.Next() {
		var h domain.OwnershipHold
		var state string
		var epoch, updated int64
		if err := rows.Scan(&h.VMID, &state, &h.MoveID, &epoch, &updated); err != nil {
			return nil, err
		}
		h.State, h.Epoch, h.UpdatedAt = domain.OwnershipState(state), uint64(epoch), time.UnixMilli(updated).UTC()
		out = append(out, h)
	}
	return out, rows.Err()
}

// PutOutbox adds or replaces key, due now.
func (s *Store) PutOutbox(ctx context.Context, key string, now time.Time) error {
	return s.putOutbox(ctx, key, now, `DO UPDATE SET seq=excluded.seq, attempts=0, next_at=excluded.next_at`)
}

// EnsureOutbox adds key, due now, unless it is already pending.
func (s *Store) EnsureOutbox(ctx context.Context, key string, now time.Time) error {
	return s.putOutbox(ctx, key, now, `DO NOTHING`)
}

func (s *Store) putOutbox(ctx context.Context, key string, now time.Time, onConflict string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var seq int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO outbox_seq(id, seq) VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET seq = seq + 1 RETURNING seq`).Scan(&seq); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO cluster_outbox(key, seq, attempts, next_at) VALUES (?, ?, 0, ?)
		 ON CONFLICT(key) `+onConflict,
		key, seq, now.UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

// ListOutbox returns every pending entry, oldest first.
func (s *Store) ListOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, seq, attempts, next_at FROM cluster_outbox ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.OutboxEntry
	for rows.Next() {
		var e domain.OutboxEntry
		var next int64
		if err := rows.Scan(&e.Key, &e.Seq, &e.Attempts, &next); err != nil {
			return nil, err
		}
		e.NextAt = time.UnixMilli(next).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteOutbox removes key if it was not replaced since seq.
func (s *Store) DeleteOutbox(ctx context.Context, key string, seq int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM cluster_outbox WHERE key = ? AND seq = ?`, key, seq)
	return err
}

// DeferOutbox records a failed attempt on key if it was not replaced since seq.
func (s *Store) DeferOutbox(ctx context.Context, key string, seq int64, attempts int, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cluster_outbox SET attempts = ?, next_at = ? WHERE key = ? AND seq = ?`,
		attempts, next.UnixMilli(), key, seq)
	return err
}
