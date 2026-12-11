// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.APIKeyStore = (*Store)(nil)

// CreateAPIKey inserts a hashed API key record into SQLite.
func (s *Store) CreateAPIKey(ctx context.Context, rec domain.APIKeyRecord) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_keys (id, identity, token_hash, prefix, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, NULL)`,
		rec.ID,
		rec.Identity,
		rec.TokenHash,
		rec.Prefix,
		rec.CreatedAt.UTC().Format(time.RFC3339Nano),
		rec.ExpiresAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("create api key %s: %w", rec.ID, err)
	}
	return nil
}

// GetAPIKeyByHash looks up an API key record by its SHA-256 hex digest.
func (s *Store) GetAPIKeyByHash(ctx context.Context, tokenHash string) (domain.APIKeyRecord, error) {
	var rec domain.APIKeyRecord
	var createdRaw, expiresRaw string
	var revokedRaw sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, identity, token_hash, prefix, created_at, expires_at, revoked_at FROM api_keys WHERE token_hash = ?`,
		tokenHash,
	).Scan(&rec.ID, &rec.Identity, &rec.TokenHash, &rec.Prefix, &createdRaw, &expiresRaw, &revokedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.APIKeyRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.APIKeyRecord{}, fmt.Errorf("get api key: %w", err)
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdRaw)
	rec.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresRaw)
	if revokedRaw.Valid && revokedRaw.String != "" {
		if t, parseErr := time.Parse(time.RFC3339Nano, revokedRaw.String); parseErr == nil {
			rec.RevokedAt = &t
		}
	}
	return rec, nil
}

// ListAPIKeys returns metadata for all issued API keys, newest first.
func (s *Store) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, identity, prefix, created_at, expires_at, revoked_at FROM api_keys ORDER BY created_at DESC`,
	)
	if err != nil {
		if isNoSuchTable(err) {
			return []domain.APIKey{}, nil
		}
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []domain.APIKey{}
	for rows.Next() {
		var k domain.APIKey
		var createdRaw, expiresRaw string
		var revokedRaw sql.NullString
		if err := rows.Scan(&k.ID, &k.Identity, &k.Prefix, &createdRaw, &expiresRaw, &revokedRaw); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		k.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdRaw)
		k.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresRaw)
		if revokedRaw.Valid && revokedRaw.String != "" {
			if t, parseErr := time.Parse(time.RFC3339Nano, revokedRaw.String); parseErr == nil {
				k.RevokedAt = &t
			}
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeAPIKey marks an API key as revoked at revokedAt.
func (s *Store) RevokeAPIKey(ctx context.Context, id string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`,
		revokedAt.UTC().Format(time.RFC3339Nano),
		id,
	)
	if err != nil {
		return fmt.Errorf("revoke api key %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("api key %s: %w", id, domain.ErrNotFound)
	}
	return nil
}
