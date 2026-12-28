// SPDX-License-Identifier: Apache-2.0
package starportissuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	starportv1 "github.com/Work-Fort/Proto/gen/go/workfort/starport/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var now = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCA(t *testing.T, cn string) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

type leafOpts struct {
	dns   []string
	eku   []x509.ExtKeyUsage
	pub   any
	after time.Time
}

func (a *ca) issue(t *testing.T, o leafOpts) (string, *x509.Certificate) {
	t.Helper()
	if o.after.IsZero() {
		o.after = now.Add(12 * time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0xabc123), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: o.after, DNSNames: o.dns, ExtKeyUsage: o.eku,
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, o.pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), c
}

func makeCSR(t *testing.T, dns ...string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key
}

func writeFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// newClient serves h over TLS and returns a client trusting root for issued
// certificates.
func newClient(t *testing.T, root *ca, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	srvPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	// A client certificate for this node (Starport authenticates it; the
	// test server does not ask for it).
	cliCA := newCA(t, "node-ca")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "node-1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, cliCA.cert, &key.PublicKey, cliCA.key)
	kder, _ := x509.MarshalECPrivateKey(key)
	c := New(Config{
		URL:         srv.URL,
		ClientCert:  writeFile(t, dir, "c.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))),
		ClientKey:   writeFile(t, dir, "c.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))),
		CACert:      writeFile(t, dir, "srv.crt", srvPEM),
		TrustBundle: writeFile(t, dir, "trust.pem", root.pem),
		NodeID:      func() string { return "node-1" },
		Now:         func() time.Time { return now },
	})
	if cap := c.Capability(); !cap.Available {
		t.Fatalf("capability: %+v", cap)
	}
	return c
}

func issued(certPEM, caPEM string, leaf *x509.Certificate) *starportv1.SignUpstreamTLSEnrollmentCSRResponse {
	sum := sha256.Sum256(leaf.Raw)
	return &starportv1.SignUpstreamTLSEnrollmentCSRResponse{EnrollmentId: "enr-1",
		Status: starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_ISSUED,
		Certificate: &starportv1.IssuedUpstreamCertificate{CertificatePem: certPEM, CaPem: caPEM,
			CertSerial: leaf.SerialNumber.Text(16), CertSha256: hex.EncodeToString(sum[:]), DnsServerName: "wiki-main.app-upstream.example"}}
}

const name = "wiki-main.app-upstream.example"

func TestSignIssuedVerified(t *testing.T) {
	root := newCA(t, "root")
	csr, key := makeCSR(t, name)
	leafPEM, leaf := root.issue(t, leafOpts{dns: []string{name}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, pub: &key.PublicKey})
	var gotPath string
	var gotReq starportv1.SignUpstreamTLSEnrollmentCSRRequest
	c := newClient(t, root, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		_ = protojson.Unmarshal(b, &gotReq)
		out, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(issued(leafPEM, root.pem, leaf))
		_, _ = w.Write(out)
	})
	res, err := c.Sign(context.Background(), domain.CredentialSignRequest{EnrollmentToken: "tok", EnrollmentID: "enr-1",
		NodeID: "node-1", PrincipalID: "p", DriveID: "d", CSRPEM: csr, CSRFingerprint: "fp"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != domain.CredentialOutcomeApproved || res.Certificate.CertSerial != "abc123" {
		t.Fatalf("result %+v", res)
	}
	if gotPath != "/api/v1/internal/upstream-tls/enrollments/enr-1/sign" || gotReq.GetCsrFingerprint() != "fp" ||
		gotReq.GetEnrollmentToken() != "tok" || gotReq.GetDriveId() != "d" || gotReq.GetPrincipalId() != "p" {
		t.Fatalf("request %s %+v", gotPath, &gotReq)
	}
}

func TestSignVerificationRejects(t *testing.T) {
	root := newCA(t, "root")
	other := newCA(t, "other")
	csr, key := makeCSR(t, name)
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	cases := map[string]func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)){
		"untrusted chain (ca_pem not trusted)": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := other.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &key.PublicKey})
			return p, other.pem, l, nil
		},
		"wrong SAN": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{"other.app-upstream.example"}, eku: server, pub: &key.PublicKey})
			return p, root.pem, l, nil
		},
		"extra SAN": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name, "x.example"}, eku: server, pub: &key.PublicKey})
			return p, root.pem, l, nil
		},
		"clientAuth EKU": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, pub: &key.PublicKey})
			return p, root.pem, l, nil
		},
		"wrong key": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &wrongKey.PublicKey})
			return p, root.pem, l, nil
		},
		"expired": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &key.PublicKey, after: now.Add(-time.Second)})
			return p, root.pem, l, nil
		},
		"serial mismatch": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &key.PublicKey})
			return p, root.pem, l, func(r *starportv1.SignUpstreamTLSEnrollmentCSRResponse) { r.Certificate.CertSerial = "ff" }
		},
		"sha256 mismatch": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &key.PublicKey})
			return p, root.pem, l, func(r *starportv1.SignUpstreamTLSEnrollmentCSRResponse) {
				r.Certificate.CertSha256 = strings.Repeat("0", 64)
			}
		},
		"root in chain": func() (string, string, *x509.Certificate, func(*starportv1.SignUpstreamTLSEnrollmentCSRResponse)) {
			p, l := root.issue(t, leafOpts{dns: []string{name}, eku: server, pub: &key.PublicKey})
			return p + root.pem, root.pem, l, nil
		},
	}
	for label, mk := range cases {
		t.Run(label, func(t *testing.T) {
			certPEM, caPEM, leaf, mut := mk()
			resp := issued(certPEM, caPEM, leaf)
			if mut != nil {
				mut(resp)
			}
			c := newClient(t, root, func(w http.ResponseWriter, r *http.Request) {
				out, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(resp)
				_, _ = w.Write(out)
			})
			_, err := c.Sign(context.Background(), domain.CredentialSignRequest{EnrollmentID: "enr-1", CSRPEM: csr})
			if !errors.Is(err, ErrUnverified) || errors.Is(err, domain.ErrIssuerDenied) {
				t.Fatalf("err = %v, want unverified (not a denial)", err)
			}
		})
	}
}

func TestErrorMapping(t *testing.T) {
	root := newCA(t, "root")
	csr, _ := makeCSR(t, name)
	for _, tc := range []struct {
		code   int
		status starportv1.UpstreamTLSEnrollmentStatus
		denied bool
		ok     domain.CredentialOutcome
	}{
		{code: 400, denied: true}, {code: 401, denied: true}, {code: 403, denied: true},
		{code: 404, denied: true}, {code: 409, denied: true},
		{code: 429}, {code: 500}, {code: 503}, {code: 408},
		{code: 200, status: starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_RETIRED, denied: true},
		{code: 200, status: starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_UNKNOWN_OUTCOME},
		{code: 200, status: starportv1.UpstreamTLSEnrollmentStatus_UPSTREAM_TLS_ENROLLMENT_STATUS_PENDING, ok: domain.CredentialOutcomePending},
	} {
		c := newClient(t, root, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			if tc.code == 200 {
				out, _ := protojson.Marshal(&starportv1.RenewUpstreamTLSCertificateResponse{Status: tc.status})
				_, _ = w.Write(out)
				return
			}
			_, _ = w.Write([]byte(`{"code":"STARPORT_ERROR_CODE_UNSPECIFIED","message":"x"}`))
		})
		res, err := c.Renew(context.Background(), domain.CredentialRenewRequest{EnrollmentID: "enr-1", CSRPEM: csr, CurrentCertSerial: "AB"})
		switch {
		case tc.denied && !errors.Is(err, domain.ErrIssuerDenied):
			t.Errorf("%d/%s: err = %v, want denial", tc.code, tc.status, err)
		case !tc.denied && errors.Is(err, domain.ErrIssuerDenied):
			t.Errorf("%d/%s: transient answer mapped to denial", tc.code, tc.status)
		case tc.ok == domain.CredentialOutcomePending && (err != nil || res.Outcome != domain.CredentialOutcomePending):
			t.Errorf("pending: %v %v", res, err)
		case !tc.denied && tc.ok != domain.CredentialOutcomePending && err == nil:
			t.Errorf("%d/%s: want a non-terminal error", tc.code, tc.status)
		}
	}
}

func TestCSRMustNameOneFullLowercaseDNS(t *testing.T) {
	c := &Client{}
	for _, dns := range [][]string{{"wiki"}, {"Wiki.example.com"}, {"*.example.com"}, {name, "b.example"}, nil} {
		csr, _ := makeCSR(t, dns...)
		if _, err := c.Sign(context.Background(), domain.CredentialSignRequest{CSRPEM: csr}); err == nil {
			t.Errorf("%v: accepted", dns)
		}
	}
}

func TestCapabilityNeedsTrustBundle(t *testing.T) {
	if c := New(Config{URL: "https://starport.example"}).Capability(); c.Available || c.UnavailableReason != "no_trust_bundle" {
		t.Fatalf("%+v", c)
	}
	if c := New(Config{}).Capability(); c.Available {
		t.Fatalf("%+v", c)
	}
}
