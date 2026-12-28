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

func (s *Service) clusterKeyFSM() (domain.ClusterCoordinator, rootdomain.ClusterStateReader) {
	if s.nodeCtrl == nil || s.nodeCtrl.raft == nil || s.nodeCtrl.raft.StateReader() == nil {
		return nil, nil
	}
	return s.nodeCtrl.raft, s.nodeCtrl.raft.StateReader()
}

// CreateAPIKey mints a revocable hashed nxk_ agent/service key replicated via Raft (when enabled) and stored in SQLite.
func (s *Service) CreateAPIKey(ctx context.Context, identity string, ttl time.Duration) (IssuedAPIKey, error) {
	rawToken, tokenHash, err := rootdomain.GenerateAPIKey()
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
			Prefix:    rootdomain.APIKeyPrefix,
			CreatedAt: now,
			ExpiresAt: expiresAt,
		},
		TokenHash: tokenHash,
	}
	if rn != nil {
		if _, found, err := fsm.GetAPIKeyByID(keyID); err != nil {
			return domain.APIKey{}, fmt.Errorf("check replicated api key id: %w", err)
		} else if found {
			return domain.APIKey{}, fmt.Errorf("api key id already registered: %w", rootdomain.ErrAlreadyExists)
		}
		payload, err := json.Marshal(rootdomain.ClusterAPIKeyRecord{
			ID:        keyID,
			Identity:  id,
			Prefix:    rootdomain.APIKeyPrefix,
			TokenHash: tokenHash,
			CreatedAt: now.Format(time.RFC3339Nano),
			ExpiresAt: expiresAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			return domain.APIKey{}, err
		}
		if _, err := rn.Propose(ctx, rootdomain.CoordinationCommand{
			Op:      rootdomain.OpUpsertAPIKey,
			Key:     keyID,
			Payload: payload,
		}); err != nil {
			return domain.APIKey{}, fmt.Errorf("replicate api key via raft: %w", err)
		}
	}
	if rn == nil && s.apiKeys != nil {
		// with consensus the key lives in the replicated table only, so no node holds a
		// local copy the others cannot see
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
	if _, fsm := s.clusterKeyFSM(); fsm != nil {
		revs, err := fsm.ListAPIKeyRevocations()
		if err != nil {
			return nil, err
		}
		for _, rev := range revs {
			k, ok := byID[rev.ID]
			if !ok || k.RevokedAt != nil {
				continue
			}
			rt, err := parseClusterTime(rev.RevokedAt)
			if err != nil {
				rt = time.Unix(0, 0).UTC()
			}
			k.RevokedAt = &rt
			byID[rev.ID] = k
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

// RevokeAPIKey marks an API key ID as revoked across Raft (when enabled) and local SQLite. It
// returns domain.ErrNotFound when no store knows the key.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) error {
	return s.RevokeAPIKeyKnown(ctx, id, false)
}

// RevokeAPIKeyKnown is RevokeAPIKey where knownElsewhere says another node (a follower that
// forwarded the request) holds the key in its own local store, so the cluster tombstone is
// recorded even though this node has no row for it.
func (s *Service) RevokeAPIKeyKnown(ctx context.Context, id string, knownElsewhere bool) error {
	rn, fsm := s.clusterKeyFSM()
	if s.apiKeys == nil && fsm == nil {
		return fmt.Errorf("api key store unavailable: %w", rootdomain.ErrValidation)
	}
	keyID := strings.TrimSpace(id)
	if keyID == "" {
		return fmt.Errorf("key id is required: %w", rootdomain.ErrValidation)
	}
	now := s.apiKeyNow()
	_, localFound, err := s.LocalAPIKey(ctx, keyID)
	if err != nil {
		return err
	}
	if rn == nil {
		if !localFound {
			return fmt.Errorf("api key %s: %w", keyID, domain.ErrNotFound)
		}
		return s.apiKeys.RevokeAPIKey(ctx, keyID, now)
	}
	_, clusterFound, err := fsm.GetAPIKeyByID(keyID)
	if err != nil {
		return fmt.Errorf("look up replicated api key: %w", err)
	}
	_, tombstoned, err := fsm.APIKeyRevocation(keyID)
	if err != nil {
		return fmt.Errorf("look up api key revocation: %w", err)
	}
	if !localFound && !clusterFound && !tombstoned && !knownElsewhere {
		return fmt.Errorf("api key %s: %w", keyID, domain.ErrNotFound)
	}
	if localFound {
		// refuse the key here at once, whatever happens to the proposal
		if err := s.apiKeys.RevokeAPIKey(ctx, keyID, now); err != nil {
			return err
		}
	}
	payload, _ := json.Marshal(struct {
		RevokedAt string `json:"revoked_at"`
	}{RevokedAt: now.Format(time.RFC3339Nano)})
	if _, err := rn.Propose(ctx, rootdomain.CoordinationCommand{
		Op:      rootdomain.OpRevokeAPIKey,
		Key:     keyID,
		Payload: payload,
	}); err != nil {
		return fmt.Errorf("replicate api key revocation via raft: %w", err)
	}
	return nil
}

// LocalAPIKey returns the key ID's row in this node's local store, if any.
func (s *Service) LocalAPIKey(ctx context.Context, id string) (domain.APIKey, bool, error) {
	if s.apiKeys == nil {
		return domain.APIKey{}, false, nil
	}
	keys, err := s.apiKeys.ListAPIKeys(ctx)
	if err != nil {
		return domain.APIKey{}, false, err
	}
	for _, k := range keys {
		if k.ID == id {
			return k, true, nil
		}
	}
	return domain.APIKey{}, false, nil
}

// RevokeLocalAPIKey marks the key ID revoked in this node's local store only, reporting whether
// a row existed. Followers call it before forwarding a revocation to the leader.
func (s *Service) RevokeLocalAPIKey(ctx context.Context, id string) (bool, error) {
	if s.apiKeys == nil {
		return false, nil
	}
	err := s.apiKeys.RevokeAPIKey(ctx, strings.TrimSpace(id), s.apiKeyNow())
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (s *Service) apiKeyNow() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// ValidateAPIKey verifies a raw nxk_ token with ValidateAPIKeyToken against this service's stores.
func (s *Service) ValidateAPIKey(ctx context.Context, rawToken string) (rootdomain.Principal, error) {
	rn, fsm := s.clusterKeyFSM()
	var cluster ClusterKeyState
	var ready func() bool
	if rn != nil {
		cluster, ready = fsm, func() bool { return rn.AwaitCaughtUp(ctx, CatchUpWait) }
	}
	return ValidateAPIKeyToken(ctx, s.apiKeys, cluster, ready, s.apiKeyNow(), rawToken)
}

// CatchUpWait bounds how long an API key check waits for this node to apply committed Raft
// state before refusing the key.
const CatchUpWait = time.Second

// ClusterKeyState is the replicated API key state ValidateAPIKeyToken consults.
type ClusterKeyState interface {
	GetAPIKeyByHash(hash string) (rootdomain.ClusterAPIKeyRecord, bool, error)
	APIKeyRevocation(id string) (rootdomain.ClusterAPIKeyRevocation, bool, error)
}

// ValidateAPIKeyToken is the one API key check. It fails closed: when cluster is set (consensus
// on) the node must be caught up with committed Raft state (ready), a key revoked or expired in
// either store or tombstoned in Raft is refused, and any lookup error or malformed timestamp
// refuses the key rather than falling back to the other store.
func ValidateAPIKeyToken(ctx context.Context, local domain.APIKeyStore, cluster ClusterKeyState, ready func() bool, now time.Time, rawToken string) (rootdomain.Principal, error) {
	deny := rootdomain.Principal{}
	if !strings.HasPrefix(rawToken, rootdomain.APIKeyPrefix) || len(rawToken) <= len(rootdomain.APIKeyPrefix) {
		return deny, rootdomain.ErrInvalidAPIKey
	}
	if local == nil && cluster == nil {
		return deny, rootdomain.ErrInvalidAPIKey
	}
	if cluster != nil && (ready == nil || !ready()) {
		return deny, rootdomain.ErrInvalidAPIKey
	}
	hash := rootdomain.HashAPIKey(rawToken)
	identity := ""
	tombstoned := func(id string) bool {
		_, found, err := cluster.APIKeyRevocation(id)
		return err != nil || found
	}
	if cluster != nil {
		cr, found, err := cluster.GetAPIKeyByHash(hash)
		if err != nil {
			return deny, rootdomain.ErrInvalidAPIKey
		}
		if found {
			if strings.TrimSpace(cr.RevokedAt) != "" || tombstoned(cr.ID) {
				return deny, rootdomain.ErrInvalidAPIKey
			}
			expiresAt, err := parseClusterTime(cr.ExpiresAt)
			if err != nil || !now.Before(expiresAt) {
				return deny, rootdomain.ErrInvalidAPIKey
			}
			identity = cr.Identity
		}
	}
	if local != nil {
		rec, err := local.GetAPIKeyByHash(ctx, hash)
		switch {
		case errors.Is(err, domain.ErrNotFound):
		case err != nil:
			return deny, rootdomain.ErrInvalidAPIKey
		default:
			if rec.RevokedAt != nil || !now.Before(rec.ExpiresAt) {
				return deny, rootdomain.ErrInvalidAPIKey
			}
			if cluster != nil && tombstoned(rec.ID) {
				return deny, rootdomain.ErrInvalidAPIKey
			}
			if identity != "" && identity != rec.Identity {
				return deny, rootdomain.ErrInvalidAPIKey
			}
			identity = rec.Identity
		}
	}
	if identity == "" {
		return deny, rootdomain.ErrInvalidAPIKey
	}
	return rootdomain.Principal{Subject: identity, AuthMethod: "apikey"}, nil
}

func apiKeyFromClusterRecord(cr rootdomain.ClusterAPIKeyRecord) (domain.APIKey, bool) {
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
