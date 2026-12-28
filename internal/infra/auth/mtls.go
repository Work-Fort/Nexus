// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// groupClusterPeers is the group of every client certificate that is a node peer.
const groupClusterPeers = domain.GroupClusterPeers

// MTLSConfig configures TLS 1.3 mutual authentication for daemon and peer HTTP traffic.
type MTLSConfig struct {
	Enabled           bool
	CAFile            string
	CertFile          string
	KeyFile           string
	RequireClientCert bool
	AllowedPeers      []string
	// SANSuffix, when set (e.g. "agents.example.net"), marks agent/service
	// client certificates: a verified DNS SAN or CN ending in "."+SANSuffix
	// yields Subject "<principal>" (suffix stripped) without the
	// cluster:peers group. Certificates without the suffix stay node peers.
	SANSuffix string
}

// loadCAAndSource loads CAFile and a certificate source for CertFile/KeyFile that reloads
// the pair from disk when it is renewed.
func loadCAAndSource(cfg MTLSConfig) (*x509.CertPool, *ClientCertSource, error) {
	if strings.TrimSpace(cfg.CAFile) == "" || strings.TrimSpace(cfg.CertFile) == "" || strings.TrimSpace(cfg.KeyFile) == "" {
		return nil, nil, errors.New("mtls requires ca_file, cert_file, and key_file")
	}
	pool, err := LoadCAPool(cfg.CAFile)
	if err != nil {
		return nil, nil, fmt.Errorf("mtls: %w", err)
	}
	src, err := NewClientCertSource(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load mtls keypair: %w", err)
	}
	return pool, src, nil
}

// ServerTLSConfig builds a TLS 1.3 server configuration verifying client certificates
// against CAFile. The server certificate is reloaded from CertFile/KeyFile when they change
// on disk; Certificates stays empty so every handshake (also on clones) asks GetCertificate.
func ServerTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	pool, src, err := loadCAAndSource(cfg)
	if err != nil {
		return nil, err
	}
	clientAuth := tls.VerifyClientCertIfGiven
	if cfg.RequireClientCert {
		clientAuth = tls.RequireAndVerifyClientCert
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: src.GetCertificate,
		ClientCAs:      pool,
		ClientAuth:     clientAuth,
	}, nil
}

// ClientTLSConfig builds a TLS 1.3 client configuration presenting CertFile/KeyFile, reloaded
// from disk when they change, and verifying CAFile.
func ClientTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	pool, src, err := loadCAAndSource(cfg)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetClientCertificate: src.GetClientCertificate,
		RootCAs:              pool,
	}, nil
}

// ExtractMTLSPrincipal inspects a verified TLS client certificate chain on r and checks allowedPeers.
func ExtractMTLSPrincipal(r *http.Request, allowedPeers []string) (Principal, bool) {
	return ExtractMTLSPrincipalWithConfig(r, MTLSConfig{AllowedPeers: allowedPeers})
}

// normalizeSANSuffix returns suffix with exactly one leading dot, or "" when unset.
func normalizeSANSuffix(suffix string) string {
	suffix = strings.ToLower(strings.Trim(strings.TrimSpace(suffix), "."))
	if suffix == "" {
		return ""
	}
	return "." + suffix
}

// agentPrincipalName reports whether name ends in suffix (with a leading dot) and, if so,
// the principal before it: "" when that part is empty or has further labels.
func agentPrincipalName(name, suffix string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if suffix == "" {
		return "", false
	}
	if name == suffix[1:] {
		return "", true // the bare suffix names no principal
	}
	if !strings.HasSuffix(name, suffix) {
		return "", false
	}
	p := strings.TrimSuffix(name, suffix)
	if p == "" || strings.Contains(p, ".") {
		return "", true
	}
	return p, true
}

// ExtractMTLSPrincipalWithConfig inspects a verified TLS client certificate chain on r.
// With cfg.SANSuffix set, a DNS SAN (checked first) or CN ending in the suffix yields an
// agent principal named without the suffix and without the cluster:peers group; AllowedPeers
// does not apply to those (policy governs agents). A certificate with any suffixed name
// whose principal is empty or multi-label, or with suffixed names for two different
// agents, is rejected, never treated as a peer. Any other certificate is a node peer:
// Subject = CN (or first DNS SAN), group cluster:peers, checked against AllowedPeers.
func ExtractMTLSPrincipalWithConfig(r *http.Request, cfg MTLSConfig) (Principal, bool) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return Principal{}, false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if suffix := normalizeSANSuffix(cfg.SANSuffix); suffix != "" {
		// A certificate naming the agent suffix anywhere is never a node peer: it
		// authenticates as that agent, or not at all when the name is malformed.
		// Every name is checked, so the outcome never depends on their order.
		agentCert, agent := false, ""
		for _, name := range append(append([]string(nil), leaf.DNSNames...), leaf.Subject.CommonName) {
			p, matched := agentPrincipalName(name, suffix)
			if !matched {
				continue
			}
			if p == "" || (agent != "" && agent != p) {
				return Principal{}, false
			}
			agentCert, agent = true, p
		}
		if agentCert {
			return Principal{Subject: agent, AuthMethod: "mtls"}, true
		}
	}
	peerID := strings.TrimSpace(leaf.Subject.CommonName)
	if peerID == "" && len(leaf.DNSNames) > 0 {
		peerID = strings.TrimSpace(leaf.DNSNames[0])
	}
	if peerID == "" {
		return Principal{}, false
	}
	if len(cfg.AllowedPeers) > 0 && !slices.Contains(cfg.AllowedPeers, peerID) {
		return Principal{}, false
	}
	return Principal{
		Subject:    peerID,
		PeerID:     peerID,
		AuthMethod: "mtls",
		Groups:     []string{groupClusterPeers},
	}, true
}
