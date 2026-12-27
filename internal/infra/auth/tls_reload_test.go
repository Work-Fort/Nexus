// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// installPair copies a cert/key pair to the live paths with an explicit modification time.
func installPair(t *testing.T, srcCert, srcKey, dstCert, dstKey string, mod time.Time) {
	t.Helper()
	installFile(t, srcCert, dstCert, mod)
	installFile(t, srcKey, dstKey, mod)
}

func installFile(t *testing.T, src, dst string, mod time.Time) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dst, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// serveTLS accepts connections on a TLS listener built from cfg; each connection gets the
// common name of the client certificate it presented (or "-") and is closed.
func serveTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				tc := c.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				cn := "-"
				if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
					cn = pc[0].Subject.CommonName
				}
				_, _ = tc.Write([]byte(cn + "\n"))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// dial makes one new TLS connection and returns the server's leaf common name and the
// client certificate common name the server reported.
func dial(t *testing.T, addr string, cfg *tls.Config) (serverCN, clientCN string) {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return c.ConnectionState().PeerCertificates[0].Subject.CommonName, line[:len(line)-1]
}

func caPool(t *testing.T, caFile string) *x509.CertPool {
	t.Helper()
	p, err := LoadCAPool(caFile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A running listener built from ServerTLSConfig (and a clone of it, as the dedicated mTLS
// listener uses) serves a renewed certificate without a restart; a half-done renewal keeps
// the last good certificate until both files match.
func TestServerTLSConfigReloadsRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, srvCert, srvKey, cliCert, cliKey, _, _ := generateTestCAAndCert(t, dir)
	cert, key := filepath.Join(dir, "live.crt"), filepath.Join(dir, "live.key")
	t0 := time.Now().Add(-time.Hour)
	installPair(t, srvCert, srvKey, cert, key, t0)

	srvTLS, err := ServerTLSConfig(MTLSConfig{Enabled: true, CAFile: ca, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if len(srvTLS.Certificates) != 0 || srvTLS.GetCertificate == nil {
		t.Fatalf("server config must serve through GetCertificate only: %d static, callback %v",
			len(srvTLS.Certificates), srvTLS.GetCertificate != nil)
	}
	dedicated := srvTLS.Clone()
	dedicated.ClientAuth = tls.RequireAndVerifyClientCert
	addrs := []string{serveTLS(t, srvTLS), serveTLS(t, dedicated)}

	client := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: caPool(t, ca), ServerName: "localhost"}
	clientPair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		t.Fatal(err)
	}
	client.Certificates = []tls.Certificate{clientPair}
	want := func(cn string) {
		t.Helper()
		for _, a := range addrs {
			if got, _ := dial(t, a, client); got != cn {
				t.Fatalf("%s served %q, want %q", a, got, cn)
			}
		}
	}
	want("node1")

	// Renewal step one: the new certificate lands before its key. Keep the old pair.
	installFile(t, cliCert, cert, t0.Add(time.Minute))
	want("node1")
	// Step two: the key follows. The new certificate is served on the next handshake.
	installFile(t, cliKey, key, t0.Add(time.Minute))
	want("peer-alpha")
}

// ClientTLSConfig presents a renewed client certificate on new connections without
// building a new config.
func TestClientTLSConfigReloadsRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, srvCert, srvKey, cliCert, cliKey, _, _ := generateTestCAAndCert(t, dir)
	srvTLS, err := ServerTLSConfig(MTLSConfig{Enabled: true, CAFile: ca, CertFile: srvCert, KeyFile: srvKey, RequireClientCert: true})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveTLS(t, srvTLS)

	cert, key := filepath.Join(dir, "client-live.crt"), filepath.Join(dir, "client-live.key")
	t0 := time.Now().Add(-time.Hour)
	installPair(t, cliCert, cliKey, cert, key, t0)
	cliTLS, err := ClientTLSConfig(MTLSConfig{Enabled: true, CAFile: ca, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if len(cliTLS.Certificates) != 0 || cliTLS.GetClientCertificate == nil {
		t.Fatal("client config must present through GetClientCertificate only")
	}
	cliTLS.ServerName = "localhost"
	if _, got := dial(t, addr, cliTLS); got != "peer-alpha" {
		t.Fatalf("client presented %q, want peer-alpha", got)
	}
	installPair(t, srvCert, srvKey, cert, key, t0.Add(time.Minute))
	if _, got := dial(t, addr, cliTLS); got != "node1" {
		t.Fatalf("client presented %q after renewal, want node1", got)
	}
}

// A file atomically replaced by rename counts as changed even when its size and
// modification time are unchanged.
func TestFileStampDetectsAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	p, tmp := filepath.Join(dir, "f"), filepath.Join(dir, "f.tmp")
	mod := time.Now().Add(-time.Hour).Truncate(time.Second)
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	write(p, "aaaa")
	before, err := stampOf(p)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := stampOf(p)
	if !before.same(again) {
		t.Fatal("unchanged file reported as changed")
	}
	write(tmp, "bbbb")
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	after, err := stampOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if after.size != before.size || !after.mod.Equal(before.mod) {
		t.Fatalf("test setup: size/mtime differ (%d/%v vs %d/%v)", after.size, after.mod, before.size, before.mod)
	}
	if before.same(after) {
		t.Fatal("atomic replacement with equal size and mtime not detected")
	}
}

// A renewal installed by atomic rename with the old modification time is still reloaded.
func TestClientCertSourceReloadsAtomicRenameSameMtime(t *testing.T) {
	dir := t.TempDir()
	_, srvCert, srvKey, cliCert, cliKey, _, _ := generateTestCAAndCert(t, dir)
	cert, key := filepath.Join(dir, "live.crt"), filepath.Join(dir, "live.key")
	mod := time.Now().Add(-time.Hour).Truncate(time.Second)
	installPair(t, srvCert, srvKey, cert, key, mod)
	src, err := NewClientCertSource(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if got := src.Subject(); got != "CN=node1" {
		t.Fatalf("subject %q", got)
	}
	for _, f := range [][2]string{{cliCert, cert}, {cliKey, key}} {
		tmp := f[1] + ".new"
		installFile(t, f[0], tmp, mod)
		if err := os.Rename(tmp, f[1]); err != nil {
			t.Fatal(err)
		}
	}
	c, err := src.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c.Leaf == nil || c.Leaf.Subject.CommonName != "peer-alpha" {
		t.Fatalf("GetCertificate after rename = %v, %v; want peer-alpha", c, err)
	}
}
