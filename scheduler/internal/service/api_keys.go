// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const defaultAPIKeyTTL = 30 * 24 * time.Hour

var (
	apiKeyIdentityRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	apiKeySHA256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func normalizeSHA256Hex(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if !apiKeySHA256RE.MatchString(s) {
		return "", fmt.Errorf("invalid sha256 fingerprint (expected 64 hex characters): %w", rootdomain.ErrValidation)
	}
	return s, nil
}

// IssuedAPIKey is returned once when an admin creates a new nxk_ API key.
type IssuedAPIKey struct {
	ID        string    `json:"id"`
	Identity  string    `json:"identity"`
	Token     string    `json:"token"`
	Prefix    string    `json:"prefix"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Service) clusterKeyFSM() (*consensus.RaftNode, *consensus.ClusterFSM) {
	if s.nodeCtrl == nil || s.nodeCtrl.raft == nil {
		return nil, nil
	}
	return s.nodeCtrl.raft, s.nodeCtrl.raft.ClusterFSM()
}

// CreateAPIKey mints a revocable hashed nxk_ agent/service key replicated via Raft (when enabled) and stored in SQLite.
func (s *Service) CreateAPIKey(ctx context.Context, identity string, ttl time.Duration) (IssuedAPIKey, error) {
	rawToken, tokenHash, err := auth.GenerateAPIKey()
	if err != nil {
		return IssuedAPIKey{}, err
	}
	meta, err := s.persistAPIKey(ctx, identity, tokenHash, ttl)
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return IssuedAPIKey{
		ID:        meta.ID,
		Identity:  meta.Identity,
		Token:     rawToken,
		Prefix:    meta.Prefix,
		CreatedAt: meta.CreatedAt,
		ExpiresAt: meta.ExpiresAt,
	}, nil
}

// RegisterAPIKey stores a client-generated API key's SHA-256 fingerprint (never handling the raw secret),
// refusing duplicates and replicating across cluster peers via Raft when enabled and saving to local SQLite.
func (s *Service) RegisterAPIKey(ctx context.Context, identity, sha256Hex string, ttl time.Duration) (domain.APIKey, error) {
	tokenHash, err := normalizeSHA256Hex(sha256Hex)
	if err != nil {
		return domain.APIKey{}, err
	}
	return s.persistAPIKey(ctx, identity, tokenHash, ttl)
}

func (s *Service) persistAPIKey(ctx context.Context, identity, tokenHash string, ttl time.Duration) (domain.APIKey, error) {
	rn, fsm := s.clusterKeyFSM()
	if s.apiKeys == nil && fsm == nil {
		return domain.APIKey{}, fmt.Errorf("api key store unavailable: %w", rootdomain.ErrValidation)
	}
	id := strings.TrimSpace(identity)
	if !apiKeyIdentityRE.MatchString(id) {
		return domain.APIKey{}, fmt.Errorf("invalid identity %q (expected alphanumeric, '.', '_', '-' up to 64 chars): %w", identity, rootdomain.ErrValidation)
	}
	if ttl < 0 {
		return domain.APIKey{}, fmt.Errorf("ttl must be positive: %w", rootdomain.ErrValidation)
	}
	if ttl == 0 {
		ttl = defaultAPIKeyTTL
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	expiresAt := now.Add(ttl)
	keyID := "key-" + tokenHash[:12]
	if fsm != nil {
		if _, found, err := fsm.GetAPIKeyByHash(tokenHash); err != nil {
			return domain.APIKey{}, fmt.Errorf("check replicated api key fingerprint: %w", err)
		} else if found {
			return domain.APIKey{}, fmt.Errorf("api key fingerprint already registered: %w", rootdomain.ErrAlreadyExists)
		}
	}
	if s.apiKeys != nil {
		if _, err := s.apiKeys.GetAPIKeyByHash(ctx, tokenHash); err == nil {
			return domain.APIKey{}, fmt.Errorf("api key fingerprint already registered: %w", rootdomain.ErrAlreadyExists)
		} else if !errors.Is(err, domain.ErrNotFound) {
			return domain.APIKey{}, err
		}
	}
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
	if rn != nil && fsm != nil {
		payload, err := json.Marshal(consensus.ClusterAPIKeyRecord{
			ID:        keyID,
			Identity:  id,
			Prefix:    auth.KeyPrefix,
			TokenHash: tokenHash,
			CreatedAt: now.Format(time.RFC3339Nano),
			ExpiresAt: expiresAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			return domain.APIKey{}, err
		}
		if _, err := rn.Propose(ctx, consensus.CoordinationCommand{
			Op:      consensus.OpUpsertAPIKey,
			Key:     keyID,
			Payload: payload,
		}); err != nil {
			return domain.APIKey{}, fmt.Errorf("replicate api key via raft: %w", err)
		}
	}
	if s.apiKeys != nil {
		if err := s.apiKeys.CreateAPIKey(ctx, rec); err != nil {
			return domain.APIKey{}, err
		}
	}
	return rec.APIKey, nil
}

// ListAPIKeys returns metadata (never hashes or raw tokens) for all replicated and local API keys.
func (s *Service) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	byID := make(map[string]domain.APIKey)
	if _, fsm := s.clusterKeyFSM(); fsm != nil {
		crecs, err := fsm.ListAPIKeys()
		if err != nil {
			return nil, err
		}
		for _, cr := range crecs {
			k, ok := apiKeyFromClusterRecord(cr)
			if ok {
				byID[k.ID] = k
			}
		}
	}
	if s.apiKeys != nil {
		localKeys, err := s.apiKeys.ListAPIKeys(ctx)
		if err != nil {
			return nil, err
		}
		for _, lk := range localKeys {
			if existing, ok := byID[lk.ID]; ok {
				if existing.RevokedAt == nil && lk.RevokedAt != nil {
					existing.RevokedAt = lk.RevokedAt
					byID[lk.ID] = existing
				}
				continue
			}
			byID[lk.ID] = lk
		}
	}
	out := make([]domain.APIKey, 0, len(byID))
	for _, k := range byID {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// RevokeAPIKey marks an API key ID as revoked across Raft (when enabled) and local SQLite.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) error {
	rn, fsm := s.clusterKeyFSM()
	if s.apiKeys == nil && fsm == nil {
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
	replicated := false
	if rn != nil && fsm != nil {
		payload, _ := json.Marshal(struct {
			RevokedAt string `json:"revoked_at"`
		}{RevokedAt: now.Format(time.RFC3339Nano)})
		if _, err := rn.Propose(ctx, consensus.CoordinationCommand{
			Op:      consensus.OpRevokeAPIKey,
			Key:     keyID,
			Payload: payload,
		}); err != nil {
			return fmt.Errorf("replicate api key revocation via raft: %w", err)
		}
		replicated = true
	}
	if s.apiKeys != nil {
		if err := s.apiKeys.RevokeAPIKey(ctx, keyID, now); err != nil {
			if !(replicated && errors.Is(err, domain.ErrNotFound)) {
				return err
			}
		}
	}
	return nil
}

// ValidateAPIKey verifies a raw nxk_ token against replicated ClusterFSM state first, falling back to SQLite.
func (s *Service) ValidateAPIKey(ctx context.Context, rawToken string) (auth.Principal, error) {
	_, fsm := s.clusterKeyFSM()
	if (s.apiKeys == nil && fsm == nil) || !strings.HasPrefix(rawToken, auth.KeyPrefix) || len(rawToken) <= len(auth.KeyPrefix) {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	hash := auth.HashAPIKey(rawToken)
	if fsm != nil {
		if cr, found, err := fsm.GetAPIKeyByHash(hash); err == nil && found {
			k, ok := apiKeyFromClusterRecord(cr)
			if !ok || k.RevokedAt != nil || !now.Before(k.ExpiresAt) {
				return auth.Principal{}, auth.ErrInvalidAPIKey
			}
			return auth.Principal{
				Subject:    k.Identity,
				AuthMethod: "apikey",
			}, nil
		}
	}
	if s.apiKeys == nil {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	rec, err := s.apiKeys.GetAPIKeyByHash(ctx, hash)
	if err != nil {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	if rec.RevokedAt != nil || !now.Before(rec.ExpiresAt) {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	return auth.Principal{
		Subject:    rec.Identity,
		AuthMethod: "apikey",
	}, nil
}

func apiKeyFromClusterRecord(cr consensus.ClusterAPIKeyRecord) (domain.APIKey, bool) {
	createdAt, err := parseClusterTime(cr.CreatedAt)
	if err != nil {
		return domain.APIKey{}, false
	}
	expiresAt, err := parseClusterTime(cr.ExpiresAt)
	if err != nil {
		return domain.APIKey{}, false
	}
	var revokedAt *time.Time
	if strings.TrimSpace(cr.RevokedAt) != "" {
		if rt, err := parseClusterTime(cr.RevokedAt); err == nil {
			revokedAt = &rt
		}
	}
	return domain.APIKey{
		ID:        cr.ID,
		Identity:  cr.Identity,
		Prefix:    cr.Prefix,
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
		RevokedAt: revokedAt,
	}, true
}

func parseClusterTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, raw)
}
