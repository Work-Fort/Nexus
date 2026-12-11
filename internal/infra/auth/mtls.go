// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
)

// MTLSConfig configures TLS 1.3 mutual authentication for daemon and peer HTTP traffic.
type MTLSConfig struct {
	Enabled           bool
	CAFile            string
	CertFile          string
	KeyFile           string
	RequireClientCert bool
	AllowedPeers      []string
}

func loadCAAndCert(cfg MTLSConfig) (*x509.CertPool, tls.Certificate, error) {
	if strings.TrimSpace(cfg.CAFile) == "" || strings.TrimSpace(cfg.CertFile) == "" || strings.TrimSpace(cfg.KeyFile) == "" {
		return nil, tls.Certificate{}, errors.New("mtls requires ca_file, cert_file, and key_file")
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("read mtls ca_file %q: %w", cfg.CAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, tls.Certificate{}, fmt.Errorf("parse mtls ca_file %q: no valid certificates", cfg.CAFile)
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("load mtls keypair: %w", err)
	}
	return pool, cert, nil
}

// ServerTLSConfig builds a TLS 1.3 server configuration verifying client certificates against CAFile.
func ServerTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	pool, cert, err := loadCAAndCert(cfg)
	if err != nil {
		return nil, err
	}
	clientAuth := tls.VerifyClientCertIfGiven
	if cfg.RequireClientCert {
		clientAuth = tls.RequireAndVerifyClientCert
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   clientAuth,
	}, nil
}

// ClientTLSConfig builds a TLS 1.3 client configuration presenting CertFile/KeyFile and verifying CAFile.
func ClientTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	pool, cert, err := loadCAAndCert(cfg)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

// ExtractMTLSPrincipal inspects a verified TLS client certificate chain on r and checks allowedPeers.
func ExtractMTLSPrincipal(r *http.Request, allowedPeers []string) (Principal, bool) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return Principal{}, false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	peerID := strings.TrimSpace(leaf.Subject.CommonName)
	if peerID == "" && len(leaf.DNSNames) > 0 {
		peerID = strings.TrimSpace(leaf.DNSNames[0])
	}
	if peerID == "" {
		return Principal{}, false
	}
	if len(allowedPeers) > 0 && !slices.Contains(allowedPeers, peerID) {
		return Principal{}, false
	}
	return Principal{
		Subject:    peerID,
		PeerID:     peerID,
		AuthMethod: "mtls",
		Groups:     []string{"cluster:peers"},
	}, true
}
