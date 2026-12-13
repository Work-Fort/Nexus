// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	rootconfig "github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// mkCerts writes a CA, a server leaf for 127.0.0.1 and a client leaf (CN team-lead) into dir.
func mkCerts(t *testing.T, dir string) (ca, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca = filepath.Join(dir, "ca.crt")
	writePEM(t, ca, "CERTIFICATE", caDER)
	leaf := func(name, cn string, serial int64, eku x509.ExtKeyUsage) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(k)
		c, kp := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		writePEM(t, c, "CERTIFICATE", der)
		writePEM(t, kp, "EC PRIVATE KEY", kd)
		return c, kp
	}
	srvCert, srvKey = leaf("srv", "node", 2, x509.ExtKeyUsageServerAuth)
	cliCert, cliKey = leaf("cli", "team-lead", 3, x509.ExtKeyUsageClientAuth)
	return
}

// A dedicated mTLS listener serves the same handler over TLS 1.3 and the middleware sees the
// client certificate's principal; the plain listener keeps serving HTTP.
func TestMTLSListenerBesidePlain(t *testing.T) {
	dir := t.TempDir()
	ca, srvCert, srvKey, cliCert, cliKey := mkCerts(t, dir)
	mcfg := auth.MTLSConfig{Enabled: true, CAFile: ca, CertFile: srvCert, KeyFile: srvKey}
	srvTLS, err := auth.ServerTLSConfig(mcfg)
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		_, _ = io.WriteString(w, p.AuthMethod+":"+p.Subject)
	})
	handler := auth.Middleware(auth.MiddlewareConfig{MTLS: mcfg, AllowLoopback: true}, h)

	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mtlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plain := newAPIServer(handler, nil)
	mtls := newAPIServer(handler, dedicatedMTLSConfig(srvTLS))
	errs := mergeErrs(serveAll(plain, []net.Listener{plainLn}), serveAll(mtls, []net.Listener{mtlsLn}))
	t.Cleanup(func() { _ = plain.Close(); _ = mtls.Close(); <-errs; <-errs })

	cliTLS, err := rootconfig.ResolveClientTLS(rootconfig.ClientTLSOptions{CertFile: cliCert, KeyFile: cliKey, CAFile: ca})
	if err != nil || cliTLS == nil {
		t.Fatalf("ResolveClientTLS: %v %v", cliTLS, err)
	}
	get := func(c *http.Client, url string) (string, error) {
		resp, err := c.Get(url)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	tlsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliTLS}}
	if got, err := get(tlsClient, "https://"+mtlsLn.Addr().String()+"/v1/x"); err != nil || got != "mtls:team-lead" {
		t.Fatalf("mtls GET = %q, %v; want mtls:team-lead", got, err)
	}
	// require_client_cert is off, yet the dedicated listener still needs a certificate.
	noCert := cliTLS.Clone()
	noCert.Certificates = nil
	anon := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: noCert}}
	if got, err := get(anon, "https://"+mtlsLn.Addr().String()+"/v1/x"); err == nil {
		t.Fatalf("client without a certificate got %q, want a handshake error", got)
	}
	if srvTLS.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("shared TLS config was modified: ClientAuth = %v", srvTLS.ClientAuth)
	}
	// Plain HTTP stays plain HTTP on the ordinary listener.
	if _, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+plainLn.Addr().String()+"/v1/x"); err != nil {
		t.Fatalf("plain GET: %v", err)
	}
	// Plain HTTP against the mTLS listener does not get the API.
	if got, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+mtlsLn.Addr().String()+"/v1/x"); err == nil && got == "mtls:team-lead" {
		t.Fatal("plain HTTP reached the API on the mTLS listener")
	}
}

func TestResolveClientTLSFlagsAndEnv(t *testing.T) {
	dir := t.TempDir()
	ca, _, _, cliCert, cliKey := mkCerts(t, dir)
	t.Setenv(rootconfig.EnvClientCert, "")
	t.Setenv(rootconfig.EnvClientKey, "")
	t.Setenv(rootconfig.EnvCACert, "")
	if c, err := rootconfig.ResolveClientTLS(rootconfig.ClientTLSOptions{}); c != nil || err != nil {
		t.Fatalf("no files: got %v, %v; want nil, nil", c, err)
	}
	if _, err := rootconfig.ResolveClientTLS(rootconfig.ClientTLSOptions{CertFile: cliCert}); err == nil {
		t.Fatal("cert without key should fail")
	}
	t.Setenv(rootconfig.EnvClientCert, cliCert)
	t.Setenv(rootconfig.EnvClientKey, cliKey)
	t.Setenv(rootconfig.EnvCACert, ca)
	c, err := rootconfig.ResolveClientTLS(rootconfig.ClientTLSOptions{})
	if err != nil || c == nil || len(c.Certificates) != 1 || c.RootCAs == nil {
		t.Fatalf("env files: got %+v, %v", c, err)
	}
}
