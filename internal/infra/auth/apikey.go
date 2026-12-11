// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// KeyPrefix identifies admin-issued revocable Nexus agent/service API keys.
const KeyPrefix = "nxk_"

// ErrInvalidAPIKey is returned when an API key is malformed, expired, revoked, or unknown.
// Error messages never contain raw token contents.
var ErrInvalidAPIKey = errors.New("invalid, expired, or revoked api key")

// APIKeyValidator validates an nxk_ bearer key and returns its authenticated Principal.
type APIKeyValidator interface {
	ValidateAPIKey(ctx context.Context, rawToken string) (Principal, error)
}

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
	rawToken = KeyPrefix + hex.EncodeToString(buf)
	return rawToken, HashAPIKey(rawToken), nil
}

// ExtractBearerAPIKey extracts a raw Bearer nxk_ token from r, reporting whether one was present.
func ExtractBearerAPIKey(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	if !strings.HasPrefix(tok, KeyPrefix) || len(tok) <= len(KeyPrefix) {
		return "", false
	}
	return tok, true
}
