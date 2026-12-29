// SPDX-License-Identifier: Apache-2.0

package hivedir

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// Credentials are this node's Hive service identity (the authz block): a client certificate
// and key, the CA that issued Hive's certificate, and a bearer token file.
type Credentials struct {
	CAFile, CertFile, KeyFile string
	// TokenFile is read on every request, so a rotated token takes effect at once.
	TokenFile string
}

// hasTLS reports whether any of the TLS files is given.
func (c Credentials) hasTLS() bool {
	return strings.TrimSpace(c.CAFile) != "" || strings.TrimSpace(c.CertFile) != "" || strings.TrimSpace(c.KeyFile) != ""
}

// NewClient returns the HTTP client the directory reads Hive with. When creds name any TLS
// file, the service identity's certificate, key and CA are used (Hive admits service
// identities, not a node's server or peer certificate); otherwise fallback (the daemon's
// own client TLS, nil when mTLS is off) is. A token file adds Authorization: Bearer.
func NewClient(creds Credentials, fallback *tls.Config) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 10 * time.Second
	if creds.hasTLS() {
		cfg, err := auth.ServiceClientTLS(creds.CAFile, creds.CertFile, creds.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("hive directory: authz %w", err)
		}
		tr.TLSClientConfig = cfg
	} else if fallback != nil {
		tr.TLSClientConfig = fallback.Clone()
	}
	var rt http.RoundTripper = tr
	if tf := strings.TrimSpace(creds.TokenFile); tf != "" {
		rt = &bearerTransport{tokenFile: tf, next: tr}
	}
	return &http.Client{Transport: rt, Timeout: 15 * time.Second}, nil
}

// bearerTransport sets Authorization: Bearer from a token file read on every request.
type bearerTransport struct {
	tokenFile string
	next      http.RoundTripper
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, err := os.ReadFile(b.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("hive directory: read token file: %w", err)
	}
	if t := strings.TrimSpace(string(raw)); t != "" {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t)
	}
	return b.next.RoundTrip(req)
}
