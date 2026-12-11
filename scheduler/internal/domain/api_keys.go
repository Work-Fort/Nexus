// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"time"
)

// APIKey is stored metadata for an admin-issued revocable agent/service key.
// The raw token is returned once at creation and never stored or re-read.
type APIKey struct {
	ID        string     `json:"id"`
	Identity  string     `json:"identity"`
	Prefix    string     `json:"prefix"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// APIKeyRecord includes the SHA-256 token hash used by the daemon's auth middleware.
type APIKeyRecord struct {
	APIKey
	TokenHash string `json:"-"`
}

// APIKeyStore persists revocable hashed API keys.
type APIKeyStore interface {
	CreateAPIKey(ctx context.Context, rec APIKeyRecord) error
	GetAPIKeyByHash(ctx context.Context, tokenHash string) (APIKeyRecord, error)
	ListAPIKeys(ctx context.Context) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, id string, revokedAt time.Time) error
}
