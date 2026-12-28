// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// KeyPrefix starts every raw API key.
const KeyPrefix = domain.APIKeyPrefix

// ErrInvalidAPIKey is returned when an API key is malformed, expired, revoked, or unknown.
var ErrInvalidAPIKey = domain.ErrInvalidAPIKey

// APIKeyValidator validates an nxk_ bearer key and returns its authenticated Principal.
type APIKeyValidator interface {
	ValidateAPIKey(ctx context.Context, rawToken string) (Principal, error)
}

// HashAPIKey returns the SHA-256 hex digest of a raw key token.
func HashAPIKey(raw string) string { return domain.HashAPIKey(raw) }

// GenerateAPIKey creates a random nxk_-prefixed API key alongside its SHA-256 hex hash.
func GenerateAPIKey() (rawToken, tokenHash string, err error) { return domain.GenerateAPIKey() }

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
