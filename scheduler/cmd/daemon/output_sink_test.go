// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/outputsink"
)

func certSum(t *testing.T, certFile string) string {
	t.Helper()
	b, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	s := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(s[:])
}

// sinkHTTP is the HTTP client of the web-bundle uploader outputSink built.
func sinkHTTP(t *testing.T, cfg *config.Config, cliTLS *tls.Config) *http.Client {
	t.Helper()
	up, err := outputSink(cfg, cliTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	return up.(outputsink.Registry)[outputsink.WebBundleType].(outputsink.WebBundle).Client.HTTP
}

// The web-bundle uploader presents builds.combine_bundle_tls's certificate, not the daemon's
// mTLS identity, and falls back to the mTLS client config when the block is absent.
func TestOutputSinkClientCertificate(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	caA, srvCert, srvKey, daemonCert, daemonKey := mkCerts(t, dirA)
	caB, _, _, upCert, upKey := mkCerts(t, dirB)

	pool := x509.NewCertPool()
	for _, f := range []string{caA, caB} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		pool.AppendCertsFromPEM(b)
	}
	pair, err := tls.LoadX509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		_, _ = io.WriteString(w, hex.EncodeToString(s[:]))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	defer srv.Close()

	mtls := &config.AuthMTLSConfig{Enabled: true, CAFile: caA, CertFile: daemonCert, KeyFile: daemonKey}
	cliTLS, err := auth.ClientTLSConfig(auth.MTLSConfig{Enabled: true, CAFile: caA, CertFile: daemonCert, KeyFile: daemonKey})
	if err != nil {
		t.Fatal(err)
	}
	presented := func(c *http.Client) string {
		t.Helper()
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// Own certificate; ca_file defaults to auth.mtls.ca_file, which verifies the server.
	cfg := &config.Config{Auth: &config.AuthConfig{MTLS: mtls}, Builds: &config.BuildsConfig{
		CombineBundleURL: srv.URL + "/api/v1",
		CombineBundleTLS: &config.CombineBundleTLSConfig{CertFile: upCert, KeyFile: upKey},
	}}
	if got := presented(sinkHTTP(t, cfg, cliTLS)); got != certSum(t, upCert) {
		t.Fatalf("presented %s, want the configured uploader certificate", got)
	}

	// Explicit ca_file that does not sign the server: the handshake fails.
	cfg.Builds.CombineBundleTLS.CAFile = caB
	if _, err := sinkHTTP(t, cfg, cliTLS).Get(srv.URL); err == nil {
		t.Fatal("server verified against the wrong ca_file")
	}

	// Block absent: the daemon's mTLS client identity, as before.
	cfg.Builds.CombineBundleTLS = nil
	if got := presented(sinkHTTP(t, cfg, cliTLS)); got != certSum(t, daemonCert) {
		t.Fatalf("presented %s, want the daemon's mTLS certificate", got)
	}

	// No URL: no sink.
	cfg.Builds.CombineBundleURL = ""
	if up, err := outputSink(cfg, cliTLS, nil); err != nil || up != nil {
		t.Fatalf("no url: %v %v", up, err)
	}
}
