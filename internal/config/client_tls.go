// SPDX-License-Identifier: Apache-2.0
package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// Environment variables naming the CLI's mutual-TLS client files when the
// --client-cert / --client-key / --ca-cert flags are not given.
const (
	EnvClientCert = "NEXUS_CLIENT_CERT"
	EnvClientKey  = "NEXUS_CLIENT_KEY"
	EnvCACert     = "NEXUS_CA_CERT"
)

// ClientTLSOptions names the PEM files for a mutual-TLS client. Empty fields
// fall back to the NEXUS_CLIENT_CERT / NEXUS_CLIENT_KEY / NEXUS_CA_CERT env vars.
type ClientTLSOptions struct {
	CertFile string
	KeyFile  string
	CAFile   string
}

func firstNonEmpty(flag, env string) string {
	if v := strings.TrimSpace(flag); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(env))
}

// ResolveClientTLS builds a TLS 1.3 client config from opts (then env). It
// returns nil, nil when no file is named, so plain HTTP keeps working. A
// client certificate needs both cert and key; a CA alone only pins the
// server's issuer.
func ResolveClientTLS(opts ClientTLSOptions) (*tls.Config, error) {
	certFile := firstNonEmpty(opts.CertFile, EnvClientCert)
	keyFile := firstNonEmpty(opts.KeyFile, EnvClientKey)
	caFile := firstNonEmpty(opts.CAFile, EnvCACert)
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("--client-cert and --client-key must be given together")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if certFile != "" {
		// Reloaded from disk when renewed, so long-running commands (mcp-bridge)
		// never present an expired client certificate.
		src, err := auth.NewClientCertSource(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		cfg.GetClientCertificate = src.GetClientCertificate
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("parse CA certificate %q: no valid certificates", caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

var clientTLS atomic.Pointer[tls.Config]

// SetClientTLS records the CLI's resolved client TLS config so shared helpers
// (such as SelectHealthyDaemon's probes) present the same certificate.
func SetClientTLS(cfg *tls.Config) { clientTLS.Store(cfg) }

// ClientTLS returns a clone of the config set with SetClientTLS, or nil.
func ClientTLS() *tls.Config {
	if c := clientTLS.Load(); c != nil {
		return c.Clone()
	}
	return nil
}
