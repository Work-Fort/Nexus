// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A renewed pair on disk is picked up on the next connection; a broken one keeps the last good.
func TestClientCertSourceReloads(t *testing.T) {
	dir := t.TempDir()
	_, _, _, cliCert, cliKey, rogueCert, rogueKey := generateTestCAAndCert(t, dir)
	cert, key := filepath.Join(dir, "up.crt"), filepath.Join(dir, "up.key")
	cp := func(src, dst string, mod time.Time) {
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
	t0 := time.Now().Add(-time.Hour)
	cp(cliCert, cert, t0)
	cp(cliKey, key, t0)
	src, err := NewClientCertSource(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	first := src.Subject()
	if first == "" {
		t.Fatal("no subject")
	}
	cp(rogueCert, cert, t0.Add(time.Minute))
	cp(rogueKey, key, t0.Add(time.Minute))
	renewed := src.Subject()
	if renewed == first {
		t.Fatalf("not reloaded: %s", renewed)
	}
	if err := os.WriteFile(cert, []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := src.Subject(); got != renewed {
		t.Fatalf("broken pair replaced the last good one: %q", got)
	}
	if _, err := NewClientCertSource(cert, key); err == nil {
		t.Fatal("broken pair loaded")
	}
	if _, err := NewClientCertSource("", key); err == nil {
		t.Fatal("missing cert_file accepted")
	}
}
