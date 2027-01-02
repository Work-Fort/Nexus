// SPDX-License-Identifier: Apache-2.0

package remotedev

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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// writeSelfSigned writes a self-signed client certificate with common name cn to cert/key,
// stamped with modification time mod.
func writeSelfSigned(t *testing.T, cn, cert, key string, mod time.Time) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path, typ string
		der       []byte
	}{{cert, "CERTIFICATE", der}, {key, "EC PRIVATE KEY", kd}} {
		if err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.typ, Bytes: f.der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f.path, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
}

// The clients of Hive and Flow present a renewed client certificate on new
// connections without being rebuilt.
func TestHiveAuthzReloadsRenewedClientCertificate(t *testing.T) {
	testReloadsClientCertificate(t, func(url, ca, cert, key string) (*http.Client, func() error, error) {
		h, err := NewHiveAuthz(HiveAuthzConfig{URL: url, CertFile: cert, KeyFile: key, CAFile: ca})
		if err != nil {
			return nil, nil, err
		}
		return h.client, func() error {
			ok, _, err := h.CheckDeviceUse(context.Background(), domain.RemoteDeviceAuthzRequest{Principal: "agent-1", Kind: "adb", Serial: "S1"})
			if err == nil && !ok {
				err = errors.New("denied")
			}
			return err
		}, nil
	})
}

func TestFlowSharesReloadsRenewedClientCertificate(t *testing.T) {
	testReloadsClientCertificate(t, func(url, ca, cert, key string) (*http.Client, func() error, error) {
		f, err := NewFlowShares(FlowSharesConfig{URL: url, CertFile: cert, KeyFile: key, CAFile: ca})
		if err != nil {
			return nil, nil, err
		}
		return f.client, func() error {
			return f.NotifyRemoteDeviceShare(context.Background(), domain.RemoteDeviceShareEvent{Action: domain.RemoteDeviceShared})
		}, nil
	})
}

func testReloadsClientCertificate(t *testing.T, dial func(url, ca, cert, key string) (*http.Client, func() error, error)) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := "-"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		mu.Lock()
		seen = append(seen, cn)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true})
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	t0 := time.Now().Add(-time.Hour)
	writeSelfSigned(t, "nexus-old", cert, key, t0)

	client, call, err := dial(srv.URL, ca, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	check := func() string {
		t.Helper()
		client.CloseIdleConnections() // a renewal applies to new connections
		if err := call(); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return seen[len(seen)-1]
	}
	if got := check(); got != "nexus-old" {
		t.Fatalf("presented %q, want nexus-old", got)
	}
	writeSelfSigned(t, "nexus-new", cert, key, t0.Add(time.Minute))
	if got := check(); got != "nexus-new" {
		t.Fatalf("presented %q after renewal, want nexus-new", got)
	}
}
