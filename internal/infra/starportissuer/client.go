// SPDX-License-Identifier: Apache-2.0

// Package starportissuer signs serverAuth drive credentials through
// Starport's upstream TLS enrollment API (workfort.starport.v1
// upstream_tls.proto), called with this node's own client certificate. It is
// one operator-configured named issuer profile; it never falls back to any
// other issuer.
package starportissuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	starportv1 "github.com/Work-Fort/Proto/gen/go/workfort/starport/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Routes of Starport's upstream TLS enrollment API (%s is the enrollment ID).
const (
	SignPathFmt  = "/api/v1/internal/upstream-tls/enrollments/%s/sign"
	RenewPathFmt = "/api/v1/internal/upstream-tls/enrollments/%s/renew"
)

// Config names Starport, this node's client certificate and the trust that
// issued certificates are verified against.
type Config struct {
	// URL is the base URL of Starport. Empty: no issuer.
	URL string
	// ClientCert and ClientKey are this node's client certificate for
	// Starport (mTLS). Read again on every handshake, so rotating them needs
	// no restart.
	ClientCert string
	ClientKey  string
	// CACert verifies Starport's server certificate (empty: system roots).
	CACert string
	// TrustBundle is PEM of the roots that issued serverAuth certificates must
	// chain to. Required, and configured independently of any answer:
	// ca_pem of an answer is never a reason to trust it.
	TrustBundle string
	// NodeID returns this node's registered ID.
	NodeID func() string
	// Timeout bounds one call (default 30s).
	Timeout time.Duration
	// Now is the clock for certificate validity (default time.Now).
	Now func() time.Time
}

// Client is a domain.CredentialIssuer for Starport.
type Client struct {
	cfg    Config
	http   *http.Client
	trust  *x509.CertPool
	reason string
}

var _ domain.CredentialIssuer = (*Client)(nil)

// New prepares the client. A missing or unusable setting is not an error: the
// capability reports why the profile is unavailable.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg}
	if strings.TrimSpace(cfg.URL) == "" {
		c.reason = "no_issuer"
		return c
	}
	if u, err := url.Parse(cfg.URL); err != nil || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		c.reason = "no_issuer"
		return c
	}
	if cfg.TrustBundle == "" {
		c.reason = "no_trust_bundle"
		return c
	}
	b, err := os.ReadFile(cfg.TrustBundle)
	if err != nil {
		c.reason = "no_trust_bundle"
		return c
	}
	c.trust = x509.NewCertPool()
	if !c.trust.AppendCertsFromPEM(b) {
		c.reason = "no_trust_bundle"
		return c
	}
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12, GetClientCertificate: c.clientCertificate}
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

// loadClientCert reads this node's client certificate and checks it is
// usable now.
func (c *Client) loadClientCert() (*tls.Certificate, string) {
	if c.cfg.ClientCert == "" || c.cfg.ClientKey == "" {
		return nil, "no_client_certificate"
	}
	pair, err := tls.LoadX509KeyPair(c.cfg.ClientCert, c.cfg.ClientKey)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, "no_client_certificate"
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, "no_client_certificate"
	}
	if !hasClientAuth(leaf) {
		return nil, "no_client_certificate"
	}
	now := c.cfg.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, "no_client_certificate"
	}
	return &pair, ""
}

// hasClientAuth: the certificate carries the clientAuth extended key usage.
func hasClientAuth(c *x509.Certificate) bool {
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

// ValidateCredentialRequest checks an enrollment's subject before any key,
// mark or record exists: exactly one full lowercase DNS SAN, no URI SAN, and
// a common name equal to it.
func (c *Client) ValidateCredentialRequest(commonName string, dnsSANs, uriSANs []string) error {
	if len(dnsSANs) != 1 || len(uriSANs) != 0 {
		return fmt.Errorf("a serverAuth credential needs exactly one DNS SAN and no URI SAN: %w", domain.ErrValidation)
	}
	if err := checkServerName(dnsSANs[0]); err != nil {
		return fmt.Errorf("%v: %w", err, domain.ErrValidation)
	}
	if commonName != dnsSANs[0] {
		return fmt.Errorf("subject_common_name must equal the DNS SAN %q: %w", dnsSANs[0], domain.ErrValidation)
	}
	return nil
}

func (c *Client) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	pair, r := c.loadClientCert()
	if r != "" {
		return &tls.Certificate{}, nil
	}
	return pair, nil
}

func (c *Client) nodeID() string {
	if c.cfg.NodeID == nil {
		return ""
	}
	return c.cfg.NodeID()
}

// Capability reports whether this profile can enroll on this node.
func (c *Client) Capability() domain.CSRIssuerCapability {
	if c.reason != "" {
		return domain.CSRIssuerCapability{UnavailableReason: c.reason}
	}
	if _, r := c.loadClientCert(); r != "" {
		return domain.CSRIssuerCapability{UnavailableReason: r}
	}
	node := c.nodeID()
	if node == "" {
		return domain.CSRIssuerCapability{UnavailableReason: "node_mismatch"}
	}
	return domain.CSRIssuerCapability{Available: true, NodeID: node}
}

// Sign calls Starport's sign route.
func (c *Client) Sign(ctx context.Context, req domain.CredentialSignRequest) (domain.CredentialIssueResult, error) {
	name, err := csrServerName(req.CSRPEM)
	if err != nil {
		return domain.CredentialIssueResult{}, fmt.Errorf("signing request: %w", err)
	}
	out := &starportv1.SignUpstreamTLSEnrollmentCSRResponse{}
	in := &starportv1.SignUpstreamTLSEnrollmentCSRRequest{
		EnrollmentToken: req.EnrollmentToken, EnrollmentId: req.EnrollmentID, NodeId: req.NodeID,
		PrincipalId: req.PrincipalID, DriveId: req.DriveID, CsrPem: req.CSRPEM, CsrFingerprint: req.CSRFingerprint,
	}
	if err := c.call(ctx, fmt.Sprintf(SignPathFmt, url.PathEscape(req.EnrollmentID)), in, out); err != nil {
		return domain.CredentialIssueResult{}, err
	}
	if out.GetEnrollmentId() != "" && out.GetEnrollmentId() != req.EnrollmentID {
		return domain.CredentialIssueResult{}, fmt.Errorf("starport answered for enrollment %q", out.GetEnrollmentId())
	}
	return c.result(out.GetStatus(), out.GetCertificate(), req.CSRPEM, name, false)
}

// Renew calls Starport's renew route. After a lost answer the same
// (current_cert_serial, csr_fingerprint) gets the recorded result again.
func (c *Client) Renew(ctx context.Context, req domain.CredentialRenewRequest) (domain.CredentialIssueResult, error) {
	name, err := csrServerName(req.CSRPEM)
	if err != nil {
		return domain.CredentialIssueResult{}, fmt.Errorf("signing request: %w", err)
	}
	out := &starportv1.RenewUpstreamTLSCertificateResponse{}
	in := &starportv1.RenewUpstreamTLSCertificateRequest{
		EnrollmentId: req.EnrollmentID, NodeId: req.NodeID, PrincipalId: req.PrincipalID, DriveId: req.DriveID,
		CsrPem: req.CSRPEM, CsrFingerprint: req.CSRFingerprint, CurrentCertSerial: strings.ToLower(req.CurrentCertSerial),
	}
	if err := c.call(ctx, fmt.Sprintf(RenewPathFmt, url.PathEscape(req.EnrollmentID)), in, out); err != nil {
		return domain.CredentialIssueResult{}, err
	}
	if out.GetEnrollmentId() != "" && out.GetEnrollmentId() != req.EnrollmentID {
		return domain.CredentialIssueResult{}, fmt.Errorf("starport answered for enrollment %q", out.GetEnrollmentId())
	}
	return c.result(out.GetStatus(), out.GetCertificate(), req.CSRPEM, name, true)
}

// ErrUnverified is a returned certificate failing the checks before install.
// Nothing is installed and the credential stays pending.
var ErrUnverified = errors.New("issued certificate failed verification")

// result maps a Starport answer. RETIRED is a definite refusal; PENDING waits;
// UNKNOWN_OUTCOME (and any status not known) is an error so the credential
// stays pending and is reconciled with the very same request.
func (c *Client) result(st starportv1.UpstreamTLSEnrollmentStatus, cert *starportv1.IssuedUpstreamCertificate,
	csrPEM, name string, renewal bool) (domain.CredentialIssueResult, error) {
	switch st {
	case starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_ISSUED:
		ic, err := c.verify(cert, csrPEM, name)
		if err != nil {
			return domain.CredentialIssueResult{}, err
		}
		return domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeApproved, Certificate: ic}, nil
	case starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_PENDING:
		if renewal {
			// A renewal never waits as PENDING (that would end the enrolled
			// credential): retry the identical request later.
			return domain.CredentialIssueResult{}, errors.New("starport renewal pending; will retry")
		}
		return domain.CredentialIssueResult{Outcome: domain.CredentialOutcomePending}, nil
	case starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_RETIRED:
		return domain.CredentialIssueResult{}, fmt.Errorf("enrollment retired: %w", domain.ErrIssuerDenied)
	case starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_UNKNOWN_OUTCOME:
		return domain.CredentialIssueResult{}, errors.New("starport outcome unknown; will reconcile")
	default:
		return domain.CredentialIssueResult{}, fmt.Errorf("starport answered status %s", st)
	}
}

// csrServerName returns the one DNS SAN of a signing request: a full,
// lowercase, non-wildcard DNS name with no other SAN of any kind.
func csrServerName(csrPEM string) (string, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	if len(csr.DNSNames) != 1 || len(csr.IPAddresses) != 0 || len(csr.URIs) != 0 || len(csr.EmailAddresses) != 0 {
		return "", errors.New("the request must have exactly one DNS SAN and nothing else")
	}
	name := csr.DNSNames[0]
	if err := checkServerName(name); err != nil {
		return "", err
	}
	if csr.Subject.CommonName != name {
		return "", fmt.Errorf("common name %q is not the DNS SAN %q", csr.Subject.CommonName, name)
	}
	return name, nil
}

// checkServerName accepts only a full lowercase RFC 1123 host name: at least
// two labels, each 1..63 of [a-z0-9-] not starting or ending with '-', at
// most 253 bytes, no leading, trailing or doubled dot, not an IP literal and
// no wildcard.
func checkServerName(name string) error {
	bad := func(why string) error { return fmt.Errorf("dns name %q %s", name, why) }
	if name == "" || len(name) > 253 {
		return bad("has a bad length")
	}
	if net.ParseIP(name) != nil {
		return bad("is an IP address")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return bad("is not a full DNS name")
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return bad("has an empty or overlong label")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return bad("has a label starting or ending with '-'")
		}
		for i := 0; i < len(l); i++ {
			ch := l[i]
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return bad("is not a lowercase host name")
			}
		}
	}
	// A dotted-decimal-like name (all numeric labels) reads as an address.
	allNum := true
	for _, l := range labels {
		for i := 0; i < len(l); i++ {
			if l[i] < '0' || l[i] > '9' {
				allNum = false
			}
		}
	}
	if allNum {
		return bad("is an IP address")
	}
	return nil
}

// verify checks an issued certificate before anything is installed: the
// chain against the configured trust bundle, the leaf key against the
// request's key, exactly the enrolled DNS SAN, serverAuth as its only
// extended key usage, validity now, and the answer's metadata against the
// leaf itself.
func (c *Client) verify(ic *starportv1.IssuedUpstreamCertificate, csrPEM, name string) (*domain.IssuedCertificate, error) {
	fail := func(format string, a ...any) (*domain.IssuedCertificate, error) {
		return nil, fmt.Errorf("%w: %s", ErrUnverified, fmt.Sprintf(format, a...))
	}
	if ic == nil {
		return fail("ISSUED without a certificate")
	}
	certs, err := parseChain(ic.GetCertificatePem())
	if err != nil {
		return fail("certificate_pem: %v", err)
	}
	leaf := certs[0]
	if leaf.IsCA {
		return fail("the leaf is a CA certificate")
	}
	if leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return fail("the leaf has no positive serial number")
	}
	inter := x509.NewCertPool()
	for _, ca := range certs[1:] {
		if !ca.IsCA || !ca.BasicConstraintsValid {
			return fail("certificate_pem holds a non-CA intermediate")
		}
		if bytes.Equal(ca.RawSubject, ca.RawIssuer) && ca.CheckSignatureFrom(ca) == nil {
			return fail("certificate_pem holds a root certificate")
		}
		inter.AddCert(ca)
	}
	// Leaf first, then intermediates in order: each signed by the next.
	for i := 0; i+1 < len(certs); i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			return fail("certificate_pem is not an ordered chain at %d: %v", i, err)
		}
	}
	if bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && leaf.CheckSignatureFrom(leaf) == nil {
		return fail("the leaf is self-signed")
	}
	now := c.cfg.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fail("the leaf is not valid now")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: name, Roots: c.trust, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fail("chain: %v", err)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		return fail("extended key usage must be serverAuth only")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name ||
		len(leaf.IPAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 {
		return fail("the leaf must have exactly the DNS SAN %q", name)
	}
	if d := ic.GetDnsServerName(); d != "" && d != name {
		return fail("dns_server_name %q is not the enrolled %q", d, name)
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return fail("signing request: %v", err)
	}
	if !samePublicKey(leaf.PublicKey, csr.PublicKey) {
		return fail("the leaf's public key is not the drive key's")
	}
	serial := leaf.SerialNumber.Text(16)
	if s := ic.GetCertSerial(); s != "" {
		v, ok := new(big.Int).SetString(strings.ReplaceAll(s, ":", ""), 16)
		if !ok || v.Cmp(leaf.SerialNumber) != 0 {
			return fail("cert_serial %q is not the leaf's", s)
		}
	}
	if err := c.verifyCAPEM(ic.GetCaPem()); err != nil {
		return fail("ca_pem: %v", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	digest := hex.EncodeToString(sum[:])
	if s := ic.GetCertSha256(); s != "" && !strings.EqualFold(s, digest) {
		return fail("cert_sha256 is not the leaf's")
	}
	if ts := ic.GetNotBefore(); ts != nil && !ts.AsTime().Equal(leaf.NotBefore) {
		return fail("not_before is not the leaf's")
	}
	if ts := ic.GetNotAfter(); ts != nil && !ts.AsTime().Equal(leaf.NotAfter) {
		return fail("not_after is not the leaf's")
	}
	return &domain.IssuedCertificate{
		CertificatePEM: ic.GetCertificatePem(), CAPEM: ic.GetCaPem(), CertSerial: serial, CertSHA256: digest,
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
	}, nil
}

// verifyCAPEM checks the answer's ca_pem before it may be written as ca.crt:
// clean PEM of CA certificates only, each one chaining to the independently
// configured trust bundle.
func (c *Client) verifyCAPEM(s string) error {
	cas, err := parseChain(s)
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, ca := range cas {
		if !ca.IsCA || !ca.BasicConstraintsValid {
			return errors.New("holds a non-CA certificate")
		}
		inter.AddCert(ca)
	}
	for _, ca := range cas {
		if _, err := ca.Verify(x509.VerifyOptions{Roots: c.trust, Intermediates: inter, CurrentTime: c.cfg.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return fmt.Errorf("not trusted: %v", err)
		}
	}
	return nil
}

// parseChain parses PEM certificates and nothing else: no other block type
// and no trailing bytes other than whitespace.
func parseChain(s string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		if t := bytes.TrimSpace(rest); len(t) != 0 && !bytes.HasPrefix(t, []byte("-----BEGIN ")) {
			return nil, errors.New("non-PEM data between or after the certificates")
		}
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if len(bytes.TrimSpace(rest)) != 0 {
				return nil, errors.New("trailing data after the PEM certificates")
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}

func samePublicKey(a, b any) bool {
	ka, err1 := x509.MarshalPKIXPublicKey(a)
	kb, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(ka, kb)
}

// call posts req. Only a definite refusal (400, 401, 403, 404, 409) wraps
// domain.ErrIssuerDenied; 429, 5xx, transport errors and anything else leave
// the outcome unknown. The request (which may hold the enrollment token) is
// never logged.
func (c *Client) call(ctx context.Context, route string, req, out proto.Message) error {
	if c.http == nil {
		return fmt.Errorf("csr issuer unavailable: %s", c.reason)
	}
	if _, r := c.loadClientCert(); r != "" {
		return fmt.Errorf("csr issuer unavailable: %s", r)
	}
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.URL, "/")+route, bytes.NewReader(body))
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
	serr := &starportv1.StarportError{}
	if len(b) > 0 {
		_ = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(b, serr)
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		return fmt.Errorf("%s (HTTP %d): %w", serr.GetCode(), resp.StatusCode, domain.ErrIssuerDenied)
	}
	return fmt.Errorf("issuer answered HTTP %d %s", resp.StatusCode, serr.GetCode())
}
