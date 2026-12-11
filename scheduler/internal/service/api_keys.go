// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const defaultAPIKeyTTL = 30 * 24 * time.Hour

var apiKeyIdentityRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// IssuedAPIKey is returned once when an admin creates a new nxk_ API key.
type IssuedAPIKey struct {
	ID        string    `json:"id"`
	Identity  string    `json:"identity"`
	Token     string    `json:"token"`
	Prefix    string    `json:"prefix"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CreateAPIKey mints a revocable hashed nxk_ agent/service key stored in SQLite.
func (s *Service) CreateAPIKey(ctx context.Context, identity string, ttl time.Duration) (IssuedAPIKey, error) {
	if s.apiKeys == nil {
		return IssuedAPIKey{}, fmt.Errorf("api key store unavailable: %w", rootdomain.ErrValidation)
	}
	id := strings.TrimSpace(identity)
	if !apiKeyIdentityRE.MatchString(id) {
		return IssuedAPIKey{}, fmt.Errorf("invalid identity %q (expected alphanumeric, '.', '_', '-' up to 64 chars): %w", identity, rootdomain.ErrValidation)
	}
	if ttl < 0 {
		return IssuedAPIKey{}, fmt.Errorf("ttl must be positive: %w", rootdomain.ErrValidation)
	}
	if ttl == 0 {
		ttl = defaultAPIKeyTTL
	}
	rawToken, tokenHash, err := auth.GenerateAPIKey()
	if err != nil {
		return IssuedAPIKey{}, err
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	expiresAt := now.Add(ttl)
	keyID := "key-" + tokenHash[:12]
	rec := domain.APIKeyRecord{
		APIKey: domain.APIKey{
			ID:        keyID,
			Identity:  id,
			Prefix:    auth.KeyPrefix,
			CreatedAt: now,
			ExpiresAt: expiresAt,
		},
		TokenHash: tokenHash,
	}
	if err := s.apiKeys.CreateAPIKey(ctx, rec); err != nil {
		return IssuedAPIKey{}, err
	}
	return IssuedAPIKey{
		ID:        keyID,
		Identity:  id,
		Token:     rawToken,
		Prefix:    auth.KeyPrefix,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, nil
}

// ListAPIKeys returns metadata (never hashes or raw tokens) for all stored API keys.
func (s *Service) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	if s.apiKeys == nil {
		return []domain.APIKey{}, nil
	}
	return s.apiKeys.ListAPIKeys(ctx)
}

// RevokeAPIKey marks an API key ID as revoked so future bearer tokens are rejected.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) error {
	if s.apiKeys == nil {
		return fmt.Errorf("api key store unavailable: %w", rootdomain.ErrValidation)
	}
	keyID := strings.TrimSpace(id)
	if keyID == "" {
		return fmt.Errorf("key id is required: %w", rootdomain.ErrValidation)
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	return s.apiKeys.RevokeAPIKey(ctx, keyID, now)
}

// ValidateAPIKey verifies a raw nxk_ token against SQLite storage and checks expiration/revocation.
func (s *Service) ValidateAPIKey(ctx context.Context, rawToken string) (auth.Principal, error) {
	if s.apiKeys == nil || !strings.HasPrefix(rawToken, auth.KeyPrefix) || len(rawToken) <= len(auth.KeyPrefix) {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	rec, err := s.apiKeys.GetAPIKeyByHash(ctx, auth.HashAPIKey(rawToken))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return auth.Principal{}, auth.ErrInvalidAPIKey
		}
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	if rec.RevokedAt != nil || !now.Before(rec.ExpiresAt) {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	return auth.Principal{
		Subject:    rec.Identity,
		AuthMethod: "apikey",
	}, nil
}
