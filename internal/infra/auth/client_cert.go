// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ClientCertSource serves a certificate loaded from a certificate and key file, reloading
// the pair when either file changes on disk, so renewals need no restart. It is checked on
// every new TLS connection, as a client (tls.Config.GetClientCertificate) or as a server
// (tls.Config.GetCertificate). A pair that fails to load after a change keeps the last good
// certificate in use, and the change is retried on the next handshake until a good pair
// appears.
type ClientCertSource struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	certMod fileStamp
	keyMod  fileStamp
}

// fileStamp identifies one version of a file: its modification time, size and identity
// (device and inode, compared with os.SameFile), so an atomic rename that replaces the
// file within the same timestamp tick and with the same length still counts as a change.
type fileStamp struct {
	mod  time.Time
	size int64
	fi   os.FileInfo
}

func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{mod: fi.ModTime(), size: fi.Size(), fi: fi}, nil
}

// same reports whether a and b describe the same version of a file.
func (a fileStamp) same(b fileStamp) bool {
	if a.fi == nil || b.fi == nil {
		return false
	}
	return a.mod.Equal(b.mod) && a.size == b.size && os.SameFile(a.fi, b.fi)
}

// NewClientCertSource loads certFile and keyFile once and fails when the pair does not load.
func NewClientCertSource(certFile, keyFile string) (*ClientCertSource, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("client certificate requires cert_file and key_file")
	}
	s := &ClientCertSource{certFile: certFile, keyFile: keyFile}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ClientCertSource) load() error {
	cs, err := stampOf(s.certFile)
	if err != nil {
		return fmt.Errorf("read cert_file %q: %w", s.certFile, err)
	}
	ks, err := stampOf(s.keyFile)
	if err != nil {
		return fmt.Errorf("read key_file %q: %w", s.keyFile, err)
	}
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load client keypair: %w", err)
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = leaf
		}
	}
	s.cert, s.certMod, s.keyMod = &cert, cs, ks
	return nil
}

// Certificate returns the current certificate, reloading it first when a file changed.
func (s *ClientCertSource) Certificate() (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, cerr := stampOf(s.certFile)
	ks, kerr := stampOf(s.keyFile)
	if cerr == nil && kerr == nil && (!cs.same(s.certMod) || !ks.same(s.keyMod)) {
		// A failed reload (for example a half-written renewal, or a new certificate
		// whose key is not written yet) keeps the last good pair and leaves the stamps
		// as they were, so the next handshake tries again.
		_ = s.load()
	}
	if s.cert == nil {
		return nil, errors.New("no client certificate loaded")
	}
	return s.cert, nil
}

// GetClientCertificate is a tls.Config.GetClientCertificate callback.
func (s *ClientCertSource) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return s.Certificate()
}

// GetCertificate is a tls.Config.GetCertificate callback, for servers. Leave
// tls.Config.Certificates empty so crypto/tls always asks it.
func (s *ClientCertSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.Certificate()
}

// Subject is the current certificate's subject, for logs. Never key material.
func (s *ClientCertSource) Subject() string {
	c, err := s.Certificate()
	if err != nil || c.Leaf == nil {
		return ""
	}
	return c.Leaf.Subject.String()
}

// LoadCAPool reads a PEM bundle of CA certificates.
func LoadCAPool(caFile string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca_file %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse ca_file %q: no valid certificates", caFile)
	}
	return pool, nil
}

// ReloadingClientTLSConfig builds a TLS 1.2+ client configuration presenting the client
// certificate of certFile/keyFile, reloaded from disk when it changes, and verifying the
// server against caFile, or against the system roots when caFile is empty.
func ReloadingClientTLSConfig(certFile, keyFile, caFile string) (*tls.Config, *ClientCertSource, error) {
	src, err := NewClientCertSource(certFile, keyFile)
	if err != nil {
		return nil, nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetClientCertificate: src.GetClientCertificate}
	if strings.TrimSpace(caFile) != "" {
		pool, err := LoadCAPool(caFile)
		if err != nil {
			return nil, nil, err
		}
		cfg.RootCAs = pool
	}
	return cfg, src, nil
}
