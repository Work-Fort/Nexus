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
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/app"
)

// writeCert writes a self-signed cert and key with the given names.
func writeCert(t *testing.T, dir, name, cn string, dns []string, uris []string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := New(tc.cfg).Capability(); got != tc.want {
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
	resp, err := c.Sign(ctx, &hivev1.SignAgentEnrollmentCSRRequest{EnrollmentId: "enr-1", EnrollmentToken: "example-single-use"})
	if err != nil || resp.GetCertificate().GetCertSerial() != "0a1b" {
		t.Fatalf("sign = %v, %v", resp, err)
	}
	if !strings.Contains(sawToken, "example-single-use") {
		t.Fatal("token not sent to the issuer")
	}
	status, body = 403, `{"code":"PROVISIONING_ERROR_CODE_DELEGATION_DENIED"}`
	if _, err := c.Renew(ctx, &hivev1.RenewAgentCertificateRequest{}); !errors.Is(err, app.ErrIssuerDenied) {
		t.Fatalf("403 = %v", err)
	}
	status, body = 503, `{"code":"PROVISIONING_ERROR_CODE_UNAVAILABLE"}`
	if _, err := c.Sign(ctx, &hivev1.SignAgentEnrollmentCSRRequest{}); err == nil || errors.Is(err, app.ErrIssuerDenied) {
		t.Fatalf("503 = %v", err)
	}
}
