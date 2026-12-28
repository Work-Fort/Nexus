// SPDX-License-Identifier: Apache-2.0

// Package hiveissuer signs drive credentials through Hive's node enrollment
// API (workfort.hive.v1 agent_enrollment.proto), called with this node's own
// enrollment-only client certificate. The node holds no CA credentials.
package hiveissuer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Routes of Hive's node enrollment API.
const (
	SignPath  = "/v1/node-enrollment/sign"
	RenewPath = "/v1/node-enrollment/renew"
)

// Config names the issuer and this node's enrollment certificate.
type Config struct {
	// HiveURL is the base URL of Hive. Empty: no issuer.
	HiveURL string
	// ClientCert and ClientKey are this node's enrollment-only certificate.
	ClientCert string
	ClientKey  string
	// CACert verifies Hive (empty: the system roots).
	CACert string
	// SharedCerts are certificates shared by nodes (for example the daemon's
	// service certificate); an enrollment certificate equal to one of them is
	// refused.
	SharedCerts []string
	// NodeID returns this node's registered ID.
	NodeID func() string
	// Timeout bounds one call (default 30s).
	Timeout time.Duration
	// Now is the clock for certificate validity (default time.Now).
	Now func() time.Time
}

// Client is a domain.CredentialIssuer for Hive.
type Client struct {
	cfg Config
	// http is nil when there is no usable issuer (reason in issuerReason).
	http         *http.Client
	issuerReason string

	mu    sync.Mutex
	stamp certStamp
	cert  *loadedCert
}

// certStamp identifies one version of the enrollment cert and key on disk.
type certStamp struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
}

// loadedCert is the enrollment certificate as last read from disk.
type loadedCert struct {
	pair   tls.Certificate
	leaf   *x509.Certificate
	reason string // a static reason the certificate is unusable
}

var _ domain.CredentialIssuer = (*Client)(nil)

// New prepares the client. A missing or unusable certificate is not an error:
// the capability reports why enrolling is unavailable. The enrollment
// certificate is read again whenever it changes on disk, so rotating it needs
// no restart.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg}
	if strings.TrimSpace(cfg.HiveURL) == "" {
		c.issuerReason = "no_issuer"
		return c
	}
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12, GetClientCertificate: c.clientCertificate}
	if cfg.CACert != "" {
		pemData, err := os.ReadFile(cfg.CACert)
		if err != nil {
			c.issuerReason = "no_issuer"
			return c
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			c.issuerReason = "no_issuer"
			return c
		}
		tcfg.RootCAs = pool
	}
	c.http = &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{TLSClientConfig: tcfg, Proxy: http.ProxyFromEnvironment}}
	return c
}

// current returns the enrollment certificate, reading it again when the cert
// or key file changed since the last read.
func (c *Client) current() *loadedCert {
	if c.cfg.ClientCert == "" || c.cfg.ClientKey == "" {
		return &loadedCert{reason: "no_enrollment_certificate"}
	}
	ci, cerr := os.Stat(c.cfg.ClientCert)
	ki, kerr := os.Stat(c.cfg.ClientKey)
	if cerr != nil || kerr != nil {
		return &loadedCert{reason: "no_enrollment_certificate"}
	}
	st := certStamp{certMod: ci.ModTime(), keyMod: ki.ModTime(), certSize: ci.Size(), keySize: ki.Size()}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && c.stamp == st {
		return c.cert
	}
	c.cert, c.stamp = c.load(), st
	return c.cert
}

// load reads and statically checks the enrollment certificate.
func (c *Client) load() *loadedCert {
	pair, err := tls.LoadX509KeyPair(c.cfg.ClientCert, c.cfg.ClientKey)
	if err != nil || len(pair.Certificate) == 0 {
		return &loadedCert{reason: "no_enrollment_certificate"}
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return &loadedCert{reason: "no_enrollment_certificate"}
	}
	lc := &loadedCert{pair: pair, leaf: leaf}
	switch {
	case !hasClientAuth(leaf):
		lc.reason = "no_enrollment_certificate"
	case isServiceIdentity(leaf) || hasWildcard(leaf):
		lc.reason = "shared_certificate"
	default:
		for _, p := range c.cfg.SharedCerts {
			if sharedMatches(p, pair.Certificate[0]) {
				lc.reason = "shared_certificate"
				break
			}
		}
	}
	return lc
}

// usable reports why lc can't be used now ("" when it can).
func (c *Client) usable(lc *loadedCert) string {
	if lc.reason != "" {
		return lc.reason
	}
	now := c.cfg.Now()
	if now.Before(lc.leaf.NotBefore) || now.After(lc.leaf.NotAfter) {
		return "no_enrollment_certificate"
	}
	return ""
}

// clientCertificate presents the current enrollment certificate, or none when
// it is unusable (Hive then refuses the handshake).
func (c *Client) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	lc := c.current()
	if c.usable(lc) != "" {
		return &tls.Certificate{}, nil
	}
	pair := lc.pair
	return &pair, nil
}

func hasClientAuth(leaf *x509.Certificate) bool {
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

// hasWildcard: a wildcard DNS SAN names many hosts, so the certificate is
// shared, never one node's own.
func hasWildcard(leaf *x509.Certificate) bool {
	for _, n := range leaf.DNSNames {
		if strings.Contains(n, "*") {
			return true
		}
	}
	return false
}

func sharedMatches(file string, der []byte) bool {
	b, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	pair, err := tls.X509KeyPair(b, nil)
	if err == nil && len(pair.Certificate) > 0 {
		return bytes.Equal(pair.Certificate[0], der)
	}
	// A bare certificate file.
	rest := b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return false
		}
		if bytes.Equal(blk.Bytes, der) {
			return true
		}
	}
}

// Capability reports whether this node can enroll: an issuer, its own
// currently valid client-auth enrollment certificate (not a shared one)
// naming this node.
func (c *Client) Capability() domain.CSRIssuerCapability {
	if c.issuerReason != "" {
		return domain.CSRIssuerCapability{UnavailableReason: c.issuerReason}
	}
	lc := c.current()
	if r := c.usable(lc); r != "" {
		return domain.CSRIssuerCapability{UnavailableReason: r}
	}
	node := ""
	if c.cfg.NodeID != nil {
		node = c.cfg.NodeID()
	}
	if node == "" || !CertNamesNode(lc.leaf, node) {
		return domain.CSRIssuerCapability{UnavailableReason: "node_mismatch"}
	}
	return domain.CSRIssuerCapability{Available: true, NodeID: node}
}

// isServiceIdentity: a service certificate ("service-<name>") is shared by
// every node of the service and never an enrollment certificate.
func isServiceIdentity(leaf *x509.Certificate) bool {
	if strings.HasPrefix(leaf.Subject.CommonName, "service-") {
		return true
	}
	for _, n := range leaf.DNSNames {
		if strings.HasPrefix(n, "service-") {
			return true
		}
	}
	return false
}

// CertNamesNode reports whether leaf names node: as its subject common name,
// a DNS SAN (exactly, or as the first label of a non-wildcard FQDN such as
// "<node>.<domain>"), or the last path segment of a URI SAN.
func CertNamesNode(leaf *x509.Certificate, node string) bool {
	if node == "" {
		return false
	}
	if leaf.Subject.CommonName == node {
		return true
	}
	for _, n := range leaf.DNSNames {
		if strings.Contains(n, "*") {
			continue
		}
		if n == node {
			return true
		}
		if first, _, ok := strings.Cut(n, "."); ok && first == node {
			return true
		}
	}
	for _, u := range leaf.URIs {
		if path.Base(u.Path) == node {
			return true
		}
	}
	return false
}

// Sign calls POST /v1/node-enrollment/sign.
func (c *Client) Sign(ctx context.Context, req domain.CredentialSignRequest) (domain.CredentialIssueResult, error) {
	out := &hivev1.SignAgentEnrollmentCSRResponse{}
	if err := c.call(ctx, SignPath, toHiveSign(req), out); err != nil {
		return domain.CredentialIssueResult{}, err
	}
	return resultFromHive(out.GetStatus(), out.GetCertificate()), nil
}

// Renew calls POST /v1/node-enrollment/renew.
func (c *Client) Renew(ctx context.Context, req domain.CredentialRenewRequest) (domain.CredentialIssueResult, error) {
	out := &hivev1.RenewAgentCertificateResponse{}
	if err := c.call(ctx, RenewPath, toHiveRenew(req), out); err != nil {
		return domain.CredentialIssueResult{}, err
	}
	return resultFromHive(out.GetStatus(), out.GetCertificate()), nil
}

// call posts req. A definite refusal (a 4xx other than 408 and 429) wraps
// domain.ErrIssuerDenied; any other failure leaves the outcome unknown. The
// request (which may hold the enrollment token) is never logged.
func (c *Client) call(ctx context.Context, route string, req, out proto.Message) error {
	if c.http == nil {
		return fmt.Errorf("csr issuer unavailable: %s", c.issuerReason)
	}
	if r := c.usable(c.current()); r != "" {
		return fmt.Errorf("csr issuer unavailable: %s", r)
	}
	// WorkFort provisioning HTTP contracts use the proto field names.
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.HiveURL, "/")+route, bytes.NewReader(body))
	if err != nil {
		return err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(hreq)
	if err != nil {
		return fmt.Errorf("issuer call: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read fully below
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("issuer reply: %w", err)
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, out); err != nil {
			return fmt.Errorf("issuer reply: %w", err)
		}
		return nil
	}
	var perr struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(b, &perr)
	if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%s (HTTP %d): %w", perr.Code, resp.StatusCode, domain.ErrIssuerDenied)
	}
	return fmt.Errorf("issuer answered HTTP %d %s", resp.StatusCode, perr.Code)
}
