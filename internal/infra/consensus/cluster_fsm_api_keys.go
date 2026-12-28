// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"strings"
	"time"
)

// ClusterAPIKeyRevocation is a replicated revocation tombstone for an API key ID. It is kept
// whether or not the key is in cluster_api_keys, so keys that only exist in a node's local
// store are refused cluster-wide too.
type ClusterAPIKeyRevocation = rootdomain.ClusterAPIKeyRevocation

// APIKeyRevokeObserver is told about revocations whenever OpRevokeAPIKey applies or a snapshot
// restores (with every restored tombstone). It runs after the FSM lock is released.
type APIKeyRevokeObserver func(revs []ClusterAPIKeyRevocation)

// SetAPIKeyRevokeObserver registers fn as the revocation observer (nil removes it).
func (f *ClusterFSM) SetAPIKeyRevokeObserver(fn APIKeyRevokeObserver) {
	f.observerMu.Lock()
	f.revokeObserver = fn
	f.observerMu.Unlock()
}

func (f *ClusterFSM) notifyAPIKeyRevoked(revs []ClusterAPIKeyRevocation) {
	f.observerMu.RLock()
	fn := f.revokeObserver
	f.observerMu.RUnlock()
	if fn != nil {
		fn(revs)
	}
}

// applyRevokeAPIKeyLocked marks the key revoked in cluster_api_keys (when present) and records a
// tombstone by key ID. The first revocation time is kept.
func (f *ClusterFSM) applyRevokeAPIKeyLocked(cmd CoordinationCommand) (ClusterAPIKeyRevocation, error) {
	id := strings.TrimSpace(cmd.Key)
	if id == "" {
		return ClusterAPIKeyRevocation{}, invalidCommand("revoke api key: key id is required")
	}
	var body struct {
		RevokedAt string `json:"revoked_at"`
	}
	revokedAt := ""
	if len(cmd.Payload) > 0 {
		if json.Unmarshal(cmd.Payload, &body) == nil && body.RevokedAt != "" {
			revokedAt = body.RevokedAt
		}
	}
	if revokedAt == "" {
		revokedAt = time.UnixMilli(entryMillis(cmd)).UTC().Format(time.RFC3339Nano)
	}
	if _, err := f.x().Exec(
		`UPDATE cluster_api_keys SET revoked_at = ? WHERE id = ? AND revoked_at = ''`, revokedAt, id,
	); err != nil {
		return ClusterAPIKeyRevocation{}, err
	}
	if _, err := f.x().Exec(
		`INSERT INTO cluster_api_key_revocations(id, revoked_at) VALUES (?, ?) ON CONFLICT(id) DO NOTHING`,
		id, revokedAt,
	); err != nil {
		return ClusterAPIKeyRevocation{}, err
	}
	var stored string
	if err := f.x().QueryRow(`SELECT revoked_at FROM cluster_api_key_revocations WHERE id = ?`, id).Scan(&stored); err != nil {
		return ClusterAPIKeyRevocation{}, err
	}
	return ClusterAPIKeyRevocation{ID: id, RevokedAt: stored}, nil
}

// APIKeyRevocation returns the revocation tombstone for key ID, if any.
func (f *ClusterFSM) APIKeyRevocation(id string) (ClusterAPIKeyRevocation, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterAPIKeyRevocation
	err := f.x().QueryRow(`SELECT id, revoked_at FROM cluster_api_key_revocations WHERE id = ?`, id).Scan(&rec.ID, &rec.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterAPIKeyRevocation{}, false, nil
	}
	if err != nil {
		return ClusterAPIKeyRevocation{}, false, err
	}
	return rec, true, nil
}

// GetAPIKeyByID looks up a replicated API key record by key ID.
func (f *ClusterFSM) GetAPIKeyByID(id string) (ClusterAPIKeyRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterAPIKeyRecord
	err := f.x().QueryRow(
		`SELECT id, identity, prefix, token_hash, created_at, expires_at, revoked_at
		 FROM cluster_api_keys WHERE id = ?`, id,
	).Scan(&rec.ID, &rec.Identity, &rec.Prefix, &rec.TokenHash, &rec.CreatedAt, &rec.ExpiresAt, &rec.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterAPIKeyRecord{}, false, nil
	}
	if err != nil {
		return ClusterAPIKeyRecord{}, false, err
	}
	return rec, true, nil
}

// ListAPIKeyRevocations returns every revocation tombstone sorted by key ID.
func (f *ClusterFSM) ListAPIKeyRevocations() ([]ClusterAPIKeyRevocation, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.apiKeyRevocationsLocked()
}

func (f *ClusterFSM) apiKeyRevocationsLocked() ([]ClusterAPIKeyRevocation, error) {
	rows, err := f.x().Query(`SELECT id, revoked_at FROM cluster_api_key_revocations ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterAPIKeyRevocation
	for rows.Next() {
		var rec ClusterAPIKeyRevocation
		if err := rows.Scan(&rec.ID, &rec.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
