// SPDX-License-Identifier: Apache-2.0
package hivedir

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue returns a leaf certificate for cn as a tls.Certificate and as PEM files in dir.
func (ca *testCA) issue(t *testing.T, dir, cn string, server bool) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	certFile, keyFile := filepath.Join(dir, cn+".crt"), filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certFile, keyFile
}

// hiveServer is an mTLS server that records the client certificate and bearer token of
// each request.
type hiveServer struct {
	*httptest.Server
	mu     sync.Mutex
	cns    []string
	tokens []string
}

func newHiveServer(t *testing.T, ca *testCA, dir string) *hiveServer {
	t.Helper()
	srvCert, _, _ := ca.issue(t, dir, "hive-server", true)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	hs := &hiveServer{}
	hs.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		hs.mu.Lock()
		hs.cns = append(hs.cns, cn)
		hs.tokens = append(hs.tokens, r.Header.Get("Authorization"))
		hs.mu.Unlock()
		_, _ = w.Write([]byte(`{"teams":[]}`))
	}))
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	hs.StartTLS()
	t.Cleanup(hs.Close)
	return hs
}

func (hs *hiveServer) last(t *testing.T) (string, string) {
	t.Helper()
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if len(hs.cns) == 0 {
		t.Fatal("no request reached the server")
	}
	return hs.cns[len(hs.cns)-1], hs.tokens[len(hs.tokens)-1]
}

func get(t *testing.T, c *http.Client, url string) {
	t.Helper()
	resp, err := c.Get(url + "/v1/directory/teams")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// The service identity (authz credentials) is presented, not the node's own certificate,
// with the bearer token read from its file on every request.
func TestNewClientPresentsServiceIdentityAndToken(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	hs := newHiveServer(t, ca, dir)
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	_, certFile, keyFile := ca.issue(t, dir, "service-nexus", false)
	nodeCert, _, _ := ca.issue(t, dir, "node-peer", false)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	nodeTLS := &tls.Config{Certificates: []tls.Certificate{nodeCert}, RootCAs: pool, MinVersion: tls.VersionTLS12}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := NewClient(Credentials{CAFile: caFile, CertFile: certFile, KeyFile: keyFile, TokenFile: tokenFile}, nodeTLS)
	if err != nil {
		t.Fatal(err)
	}
	get(t, c, hs.URL)
	if cn, tok := hs.last(t); cn != "service-nexus" || tok != "Bearer tok-1" {
		t.Fatalf("presented %q with %q, want service-nexus with Bearer tok-1", cn, tok)
	}
	// a rotated token takes effect on the next request
	if err := os.WriteFile(tokenFile, []byte("tok-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	get(t, c, hs.URL)
	if _, tok := hs.last(t); tok != "Bearer tok-2" {
		t.Fatalf("token %q after rotation, want Bearer tok-2", tok)
	}
}

// Without authz TLS files the daemon's own client TLS is used, and no token is sent.
func TestNewClientFallsBackToDaemonTLS(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	hs := newHiveServer(t, ca, dir)
	nodeCert, _, _ := ca.issue(t, dir, "node-peer", false)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	nodeTLS := &tls.Config{Certificates: []tls.Certificate{nodeCert}, RootCAs: pool, MinVersion: tls.VersionTLS12}

	c, err := NewClient(Credentials{}, nodeTLS)
	if err != nil {
		t.Fatal(err)
	}
	get(t, c, hs.URL)
	if cn, tok := hs.last(t); cn != "node-peer" || tok != "" {
		t.Fatalf("presented %q with %q, want node-peer without a token", cn, tok)
	}
}

func TestNewClientRejectsHalfPair(t *testing.T) {
	if _, err := NewClient(Credentials{CertFile: "/nonexistent.crt"}, nil); err == nil {
		t.Fatal("cert_file without key_file accepted")
	}
}
