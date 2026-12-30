// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.ExecTokenStore = (*Store)(nil)

// CreateExecToken stores t and removes tokens that have expired.
func (s *Store) CreateExecToken(ctx context.Context, t *domain.ExecToken, hash string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vm_exec_tokens WHERE expires_at <= $1`, t.CreatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("remove expired exec tokens: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO vm_exec_tokens (id, vm_id, token_hash, owner, run_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		t.ID, t.VMID, hash, t.Owner, t.RunID, t.CreatedAt.UnixMilli(), t.ExpiresAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store exec token: %w", err)
	}
	return nil
}

// ExecTokenByHash returns the token with this hash.
func (s *Store) ExecTokenByHash(ctx context.Context, hash string) (*domain.ExecToken, error) {
	var t domain.ExecToken
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT id, vm_id, owner, run_id, created_at, expires_at
		FROM vm_exec_tokens WHERE token_hash = $1`, hash).
		Scan(&t.ID, &t.VMID, &t.Owner, &t.RunID, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("exec token: %w", domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read exec token: %w", err)
	}
	t.CreatedAt, t.ExpiresAt = time.UnixMilli(created).UTC(), time.UnixMilli(expires).UTC()
	return &t, nil
}

// BindExecTokens gives the tokens for the VM's next run to runID.
func (s *Store) BindExecTokens(ctx context.Context, vmID, runID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("bind exec tokens: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after the commit
	if _, err := tx.ExecContext(ctx, `DELETE FROM vm_exec_tokens WHERE vm_id = $1 AND run_id <> '' AND run_id <> $2`, vmID, runID); err != nil {
		return fmt.Errorf("end exec tokens of earlier runs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vm_exec_tokens SET run_id = $1 WHERE vm_id = $2 AND run_id = ''`, runID, vmID); err != nil {
		return fmt.Errorf("bind exec tokens: %w", err)
	}
	return tx.Commit()
}

// DeleteExecToken removes one token of the VM.
func (s *Store) DeleteExecToken(ctx context.Context, vmID, id string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vm_exec_tokens WHERE vm_id = $1 AND id = $2`, vmID, id); err != nil {
		return fmt.Errorf("remove exec token: %w", err)
	}
	return nil
}

// DeleteExecTokens removes all tokens of the VM.
func (s *Store) DeleteExecTokens(ctx context.Context, vmID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vm_exec_tokens WHERE vm_id = $1`, vmID); err != nil {
		return fmt.Errorf("remove exec tokens: %w", err)
	}
	return nil
}

// ExecTokenDefaultTTL reads the default lifetime.
func (s *Store) ExecTokenDefaultTTL(ctx context.Context) (time.Duration, error) {
	var sec int64
	if err := s.db.QueryRowContext(ctx, `SELECT default_ttl_sec FROM exec_token_settings WHERE id = 1`).Scan(&sec); err != nil {
		return 0, fmt.Errorf("read the default exec token lifetime: %w", err)
	}
	return time.Duration(sec) * time.Second, nil
}
