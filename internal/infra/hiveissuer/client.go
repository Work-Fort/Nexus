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
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/app"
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
}

// Client is an app.CredentialIssuer for Hive.
type Client struct {
	cfg    Config
	leaf   *x509.Certificate
	reason string
	http   *http.Client
}

var _ app.CredentialIssuer = (*Client)(nil)

// New loads the enrollment certificate. A missing or unusable certificate is
// not an error: the capability reports why enrolling is unavailable.
func New(cfg Config) *Client {
	c := &Client{cfg: cfg}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
		c.cfg.Timeout = cfg.Timeout
	}
	switch {
	case strings.TrimSpace(cfg.HiveURL) == "":
		c.reason = "no_issuer"
		return c
	case cfg.ClientCert == "" || cfg.ClientKey == "":
		c.reason = "no_enrollment_certificate"
		return c
	}
	pair, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil || len(pair.Certificate) == 0 {
		c.reason = "no_enrollment_certificate"
		return c
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		c.reason = "no_enrollment_certificate"
		return c
	}
	c.leaf = leaf
	for _, p := range cfg.SharedCerts {
		if sharedMatches(p, pair.Certificate[0]) {
			c.reason = "shared_certificate"
			return c
		}
	}
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	if cfg.CACert != "" {
		pemData, err := os.ReadFile(cfg.CACert)
		if err != nil {
			c.reason = "no_issuer"
			return c
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			c.reason = "no_issuer"
			return c
		}
		tcfg.RootCAs = pool
	}
	c.http = &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{TLSClientConfig: tcfg, Proxy: http.ProxyFromEnvironment}}
	return c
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
// enrollment certificate (not a shared one) naming this node exactly.
func (c *Client) Capability() app.CSRIssuerCapability {
	if c.reason != "" {
		return app.CSRIssuerCapability{UnavailableReason: c.reason}
	}
	node := ""
	if c.cfg.NodeID != nil {
		node = c.cfg.NodeID()
	}
	if node == "" {
		return app.CSRIssuerCapability{UnavailableReason: "node_mismatch"}
	}
	if isServiceIdentity(c.leaf) {
		return app.CSRIssuerCapability{UnavailableReason: "shared_certificate"}
	}
	if !CertNamesNode(c.leaf, node) {
		return app.CSRIssuerCapability{UnavailableReason: "node_mismatch"}
	}
	return app.CSRIssuerCapability{Available: true, NodeID: node}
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

// CertNamesNode reports whether leaf names node exactly: as its subject
// common name, a DNS SAN, or the last path segment of a URI SAN.
func CertNamesNode(leaf *x509.Certificate, node string) bool {
	if leaf.Subject.CommonName == node {
		return true
	}
	for _, n := range leaf.DNSNames {
		if n == node {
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
func (c *Client) Sign(ctx context.Context, req *hivev1.SignAgentEnrollmentCSRRequest) (*hivev1.SignAgentEnrollmentCSRResponse, error) {
	out := &hivev1.SignAgentEnrollmentCSRResponse{}
	return out, c.call(ctx, SignPath, req, out)
}

// Renew calls POST /v1/node-enrollment/renew.
func (c *Client) Renew(ctx context.Context, req *hivev1.RenewAgentCertificateRequest) (*hivev1.RenewAgentCertificateResponse, error) {
	out := &hivev1.RenewAgentCertificateResponse{}
	return out, c.call(ctx, RenewPath, req, out)
}

// call posts req. A definite refusal (a 4xx other than 408 and 429) wraps
// app.ErrIssuerDenied; any other failure leaves the outcome unknown. The
// request (which may hold the enrollment token) is never logged.
func (c *Client) call(ctx context.Context, route string, req, out proto.Message) error {
	if c.http == nil {
		return fmt.Errorf("csr issuer unavailable: %s", c.reason)
	}
	body, err := protojson.Marshal(req)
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
		return fmt.Errorf("%s (HTTP %d): %w", perr.Code, resp.StatusCode, app.ErrIssuerDenied)
	}
	return fmt.Errorf("issuer answered HTTP %d %s", resp.StatusCode, perr.Code)
}
