// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// HeaderPeerToken is an explicit peer-authentication header carrying the shared peer token.
const HeaderPeerToken = "X-Nexus-Peer-Token"

// LoadPeerTokenFile reads and trims a shared peer authentication secret from disk without
// echoing its contents on error.
func LoadPeerTokenFile(filePath string) (string, error) {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("read peer token file %q: %w", filePath, err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("peer token file is empty")
	}
	return tok, nil
}

type peerTokenTransport struct {
	base  http.RoundTripper
	token string
}

// NewPeerTokenTransport wraps base to inject Authorization: Bearer <token> on outbound
// daemon-to-daemon requests when no Authorization header is already present.
func NewPeerTokenTransport(base http.RoundTripper, token string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return base
	}
	return &peerTokenTransport{base: base, token: tok}
}

func (t *peerTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.TrimSpace(req.Header.Get("Authorization")) != "" {
		return t.base.RoundTrip(req)
	}
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

// Unwrap returns the transport t wraps.
func (t *peerTokenTransport) Unwrap() http.RoundTripper { return t.base }

// ApplyPeerAuth sets the peer token on h unless h already carries an
// Authorization header, as RoundTrip does. Dialers that cannot go through
// RoundTrip (WebSocket) use it.
func (t *peerTokenTransport) ApplyPeerAuth(h http.Header) {
	if strings.TrimSpace(h.Get("Authorization")) == "" {
		h.Set("Authorization", "Bearer "+t.token)
	}
}
