// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// APIKeyPrefix starts every raw API key.
const APIKeyPrefix = "nxk_"

// ErrInvalidAPIKey is returned when an API key is malformed, expired, revoked, or unknown.
// Error messages never contain raw token contents.
var ErrInvalidAPIKey = errors.New("invalid, expired, or revoked api key")

// HashAPIKey returns the SHA-256 hex digest of a raw key token.
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateAPIKey creates a random nxk_-prefixed API key alongside its SHA-256 hex hash.
func GenerateAPIKey() (rawToken, tokenHash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate api key: %w", err)
	}
	rawToken = APIKeyPrefix + hex.EncodeToString(buf)
	return rawToken, HashAPIKey(rawToken), nil
}

// AdminTier is the administrative tier of a caller.
type AdminTier int

const (
	// TierNone may not administer.
	TierNone AdminTier = iota
	// TierDelegated is a delegated operations admin (policy:delegate, key:admin or admin:keys).
	TierDelegated
	// TierSuper is a protected super-admin (bootstrap admin, policy:admin, "*", loopback or a
	// cluster peer).
	TierSuper
)

// String names the tier.
func (t AdminTier) String() string {
	switch t {
	case TierSuper:
		return "super"
	case TierDelegated:
		return "delegated"
	default:
		return "none"
	}
}
