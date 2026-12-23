// SPDX-License-Identifier: Apache-2.0
package cmd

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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// testPKI writes a CA, a server certificate for 127.0.0.1 and a client certificate, all PEM,
// into dir and returns the CA pool and the server's certificate.
func testPKI(t *testing.T, dir string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, tmpl *x509.Certificate) ([]byte, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.SerialNumber = big.NewInt(serial)
		tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}
	writePEM := func(name, typ string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyDER := func(k *ecdsa.PrivateKey) []byte {
		b, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	writePEM("ca.pem", "CERTIFICATE", caDER)
	cliDER, cliKey := issue(2, &x509.Certificate{Subject: pkix.Name{CommonName: "operator"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	writePEM("client.pem", "CERTIFICATE", cliDER)
	writePEM("client-key.pem", "EC PRIVATE KEY", keyDER(cliKey))
	srvDER, srvKey := issue(3, &x509.Certificate{Subject: pkix.Name{CommonName: "daemon"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
}

// mtlsDaemon starts a daemon stand-in that only accepts callers with a client certificate the
// test CA signed, and counts the reloads it was asked for.
func mtlsDaemon(t *testing.T, pool *x509.CertPool, cert tls.Certificate) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var reloads atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/admin/reload" {
			reloads.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engines":1,"tools":2,"accept_workers_from":0}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &reloads
}

func daemonRoot(t *testing.T) *cobra.Command {
	t.Helper()
	root := &cobra.Command{Use: "nexus", SilenceUsage: true, SilenceErrors: true,
		PersistentPreRunE: func(*cobra.Command, []string) error { return errHostHook }}
	c := Mount(root, "test")
	d := &cobra.Command{Use: "daemon"}
	d.AddCommand(c.DaemonStopCmd(), c.DaemonRestartCmd(), c.DaemonReloadCmd())
	root.AddCommand(d)
	return root
}

func clearClientEnv(t *testing.T, dir string) {
	t.Helper()
	for _, k := range []string{"NEXUS_ADDR", "NEXUS_SCHEDULER__URL", "NEXUS_DAEMONS", "NEXUS_TOKEN", "NEXUS_IDENTITY",
		"NEXUS_CREDENTIALS_FILE", "NEXUS_TOKEN_FILE", "NEXUS_CLIENT_CERT", "NEXUS_CLIENT_KEY", "NEXUS_CA_CERT"} {
		t.Setenv(k, "")
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "xdg"))
	t.Chdir(dir)
}

// TestDaemonReloadMTLS: nexus daemon reload reaches a daemon that only accepts mutual TLS
// when it has a client certificate, and is refused without one, whether the URL comes from
// --addr, --url or NEXUS_ADDR (the VM commands' variable).
func TestDaemonReloadMTLS(t *testing.T) {
	dir := t.TempDir()
	clearClientEnv(t, dir)
	pool, srvCert := testPKI(t, dir)
	srv, reloads := mtlsDaemon(t, pool, srvCert)
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, nest("url: http://127.0.0.1:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsArgs := []string{"--client-cert", filepath.Join(dir, "client.pem"), "--client-key", filepath.Join(dir, "client-key.pem"),
		"--ca-cert", filepath.Join(dir, "ca.pem")}

	run := func(env string, args ...string) (string, error) {
		t.Helper()
		t.Setenv("NEXUS_ADDR", env)
		root := daemonRoot(t)
		var out strings.Builder
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append([]string{"--config", cfg, "daemon", "reload"}, args...))
		err := root.Execute()
		return out.String(), err
	}

	for _, tc := range []struct {
		name string
		env  string
		args []string
	}{
		{"addr flag", "", []string{"--addr", srv.URL}},
		{"url flag", "", []string{"--url", srv.URL}},
		{"NEXUS_ADDR", srv.URL, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := reloads.Load()
			out, err := run(tc.env, append(append([]string{}, tc.args...), tlsArgs...)...)
			if err != nil {
				t.Fatalf("with a client certificate: %v (output %q)", err, out)
			}
			if !strings.Contains(out, "config reloaded: 1 engines, 2 tools") {
				t.Fatalf("output = %q", out)
			}
			if got := reloads.Load() - before; got != 1 {
				t.Fatalf("daemon saw %d reloads, want 1", got)
			}

			// only the CA: the server is trusted, but the daemon refuses the handshake
			before = reloads.Load()
			if out, err := run(tc.env, append(append([]string{}, tc.args...), "--ca-cert", filepath.Join(dir, "ca.pem"))...); err == nil {
				t.Fatalf("without a client certificate the reload succeeded: %q", out)
			}
			if got := reloads.Load() - before; got != 0 {
				t.Fatalf("daemon saw %d reloads without a client certificate", got)
			}
		})
	}
}

// TestDaemonCmdIgnoresSchedulerURL: with nothing naming a daemon, the daemon commands go to
// "listen" like the VM commands, not to scheduler.url (which may be a mutual-TLS listener
// meant for other machines).
func TestDaemonCmdIgnoresSchedulerURL(t *testing.T) {
	dir := t.TempDir()
	clearClientEnv(t, dir)
	var hits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/admin/reload" {
			hits.Add(1)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer local.Close()
	cfg := filepath.Join(dir, "config.yaml")
	doc := "listen: " + strings.TrimPrefix(local.URL, "http://") + "\n" + string(nest("url: https://127.0.0.1:1\n"))
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	root := daemonRoot(t)
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--config", cfg, "daemon", "reload"})
	if err := root.Execute(); err != nil {
		t.Fatalf("reload: %v (output %q)", err, out.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("local listener saw %d reloads, want 1", hits.Load())
	}
}
