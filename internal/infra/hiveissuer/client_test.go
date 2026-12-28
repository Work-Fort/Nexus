// SPDX-License-Identifier: Apache-2.0
package hiveissuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// writeCert writes a self-signed client-auth cert and key with the given
// names, valid for an hour around now.
func writeCert(t *testing.T, dir, name, cn string, dns []string, uris []string) (string, string) {
	t.Helper()
	return writeCertWith(t, dir, name, cn, dns, uris, func(*x509.Certificate) {})
}

func writeCertWith(t *testing.T, dir, name, cn string, dns []string, uris []string, edit func(*x509.Certificate)) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	edit(tmpl)
	for _, u := range uris {
		pu, _ := url.Parse(u)
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	cp, kp := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	_ = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	return cp, kp
}

func node(id string) func() string { return func() string { return id } }

func TestCapability(t *testing.T) {
	dir := t.TempDir()
	own, ownKey := writeCert(t, dir, "own", "enroll", nil, []string{"spiffe://example.test/node/node-1"})
	shared, sharedKey := writeCert(t, dir, "shared", "service-nexus", nil, nil)
	byName, byNameKey := writeCert(t, dir, "byname", "node-1", nil, nil)
	fqdn, fqdnKey := writeCert(t, dir, "fqdn", "enroll", []string{"node-1.enroll.example.test"}, nil)
	otherFQDN, otherFQDNKey := writeCert(t, dir, "otherfqdn", "enroll", []string{"node-2.enroll.example.test"}, nil)
	wild, wildKey := writeCert(t, dir, "wild", "node-1", []string{"*.enroll.example.test"}, nil)
	expired, expiredKey := writeCertWith(t, dir, "expired", "node-1", nil, nil, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	})
	future, futureKey := writeCertWith(t, dir, "future", "node-1", nil, nil, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	})
	serverOnly, serverOnlyKey := writeCertWith(t, dir, "serveronly", "node-1", nil, nil, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	for _, tc := range []struct {
		name string
		cfg  Config
		want app.CSRIssuerCapability
	}{
		{"no issuer", Config{ClientCert: own, ClientKey: ownKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_issuer"}},
		{"no cert", Config{HiveURL: "https://hive.example.test", NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_enrollment_certificate"}},
		{"unreadable cert", Config{HiveURL: "https://hive.example.test", ClientCert: filepath.Join(dir, "x"), ClientKey: ownKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_enrollment_certificate"}},
		{"service cert", Config{HiveURL: "https://hive.example.test", ClientCert: shared, ClientKey: sharedKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "shared_certificate"}},
		{"listed shared", Config{HiveURL: "https://hive.example.test", ClientCert: own, ClientKey: ownKey, SharedCerts: []string{own}, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "shared_certificate"}},
		{"other node", Config{HiveURL: "https://hive.example.test", ClientCert: own, ClientKey: ownKey, NodeID: node("node-2")}, app.CSRIssuerCapability{UnavailableReason: "node_mismatch"}},
		{"node unknown", Config{HiveURL: "https://hive.example.test", ClientCert: own, ClientKey: ownKey, NodeID: node("")}, app.CSRIssuerCapability{UnavailableReason: "node_mismatch"}},
		{"uri san", Config{HiveURL: "https://hive.example.test", ClientCert: own, ClientKey: ownKey, NodeID: node("node-1")}, app.CSRIssuerCapability{Available: true, NodeID: "node-1"}},
		{"common name", Config{HiveURL: "https://hive.example.test", ClientCert: byName, ClientKey: byNameKey, NodeID: node("node-1")}, app.CSRIssuerCapability{Available: true, NodeID: "node-1"}},
		{"fqdn san", Config{HiveURL: "https://hive.example.test", ClientCert: fqdn, ClientKey: fqdnKey, NodeID: node("node-1")}, app.CSRIssuerCapability{Available: true, NodeID: "node-1"}},
		{"fqdn other node", Config{HiveURL: "https://hive.example.test", ClientCert: otherFQDN, ClientKey: otherFQDNKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "node_mismatch"}},
		{"wildcard san", Config{HiveURL: "https://hive.example.test", ClientCert: wild, ClientKey: wildKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "shared_certificate"}},
		{"expired", Config{HiveURL: "https://hive.example.test", ClientCert: expired, ClientKey: expiredKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_enrollment_certificate"}},
		{"not yet valid", Config{HiveURL: "https://hive.example.test", ClientCert: future, ClientKey: futureKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_enrollment_certificate"}},
		{"no client auth", Config{HiveURL: "https://hive.example.test", ClientCert: serverOnly, ClientKey: serverOnlyKey, NodeID: node("node-1")}, app.CSRIssuerCapability{UnavailableReason: "no_enrollment_certificate"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := New(tc.cfg).Capability(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCallMapsAnswers(t *testing.T) {
	dir := t.TempDir()
	own, ownKey := writeCert(t, dir, "own", "node-1", nil, nil)
	var status int
	var body string
	var sawToken string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			t.Error("no client certificate")
		}
		b, _ := io.ReadAll(r.Body)
		sawToken = string(b)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c := New(Config{HiveURL: srv.URL, ClientCert: own, ClientKey: ownKey, CACert: caFile, NodeID: node("node-1")})
	ctx := context.Background()

	status, body = 200, `{"enrollmentId":"enr-1","status":"AGENT_ENROLLMENT_STATUS_ENROLLED","certificate":{"certSerial":"0a1b"},"extra":1}`
	resp, err := c.Sign(ctx, domain.CredentialSignRequest{EnrollmentID: "enr-1", EnrollmentToken: "example-single-use"})
	if err != nil || resp.Outcome != domain.CredentialOutcomeApproved || resp.Certificate == nil || resp.Certificate.CertSerial != "0a1b" {
		t.Fatalf("sign = %v, %v", resp, err)
	}
	if !strings.Contains(sawToken, "example-single-use") {
		t.Fatal("token not sent to the issuer")
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(sawToken), &sent); err != nil {
		t.Fatal(err)
	}
	if _, ok := sent["enrollment_token"]; !ok {
		t.Fatalf("request not snake_case: %s", sawToken)
	}
	if _, ok := sent["enrollmentToken"]; ok {
		t.Fatalf("request has camelCase fields: %s", sawToken)
	}
	if _, err := c.Renew(ctx, domain.CredentialRenewRequest{CurrentCertSerial: "0a1b", CSRFingerprint: "ab"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sawToken, `"current_cert_serial"`) || !strings.Contains(sawToken, `"csr_fingerprint"`) {
		t.Fatalf("renew request not snake_case: %s", sawToken)
	}
	status, body = 403, `{"code":"PROVISIONING_ERROR_CODE_DELEGATION_DENIED"}`
	if _, err := c.Renew(ctx, domain.CredentialRenewRequest{}); !errors.Is(err, domain.ErrIssuerDenied) {
		t.Fatalf("403 = %v", err)
	}
	status, body = 503, `{"code":"PROVISIONING_ERROR_CODE_UNAVAILABLE"}`
	if _, err := c.Sign(ctx, domain.CredentialSignRequest{}); err == nil || errors.Is(err, domain.ErrIssuerDenied) {
		t.Fatalf("503 = %v", err)
	}
}

// TestRotationReload: replacing the enrollment cert on disk takes effect
// without a new client (no daemon restart).
func TestRotationReload(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir, "enr", "node-2", nil, nil)
	c := New(Config{HiveURL: "https://hive.example.test", ClientCert: cp, ClientKey: kp, NodeID: node("node-1")})
	if got := c.Capability(); got.UnavailableReason != "node_mismatch" {
		t.Fatalf("before rotation: %+v", got)
	}
	// Rotate to a cert naming this node; force a different mtime in case the
	// filesystem's clock granularity hides the rewrite.
	writeCert(t, dir, "enr", "node-1", nil, nil)
	later := time.Now().Add(time.Minute)
	_ = os.Chtimes(cp, later, later)
	_ = os.Chtimes(kp, later, later)
	if got := c.Capability(); !got.Available || got.NodeID != "node-1" {
		t.Fatalf("after rotation: %+v", got)
	}
	// Rotate to a shared certificate: refused again.
	writeCert(t, dir, "enr", "service-nexus", nil, nil)
	later = later.Add(time.Minute)
	_ = os.Chtimes(cp, later, later)
	_ = os.Chtimes(kp, later, later)
	if got := c.Capability(); got.UnavailableReason != "shared_certificate" {
		t.Fatalf("after shared rotation: %+v", got)
	}
}

// TestExpiryByClock: validity follows the clock, not only load time.
func TestExpiryByClock(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir, "enr", "node-1", nil, nil)
	now := time.Now()
	c := New(Config{HiveURL: "https://hive.example.test", ClientCert: cp, ClientKey: kp, NodeID: node("node-1"), Now: func() time.Time { return now }})
	if !c.Capability().Available {
		t.Fatal("expected available")
	}
	now = now.Add(2 * time.Hour)
	if got := c.Capability(); got.UnavailableReason != "no_enrollment_certificate" {
		t.Fatalf("after expiry: %+v", got)
	}
	if _, err := c.Sign(context.Background(), domain.CredentialSignRequest{}); err == nil {
		t.Fatal("sign with expired cert should not dispatch")
	}
}
