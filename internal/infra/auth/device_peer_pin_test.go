// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

const attachPath = "/v1/peer/remote-devices/attach"

func TestCertSPKISHA256AndPinFormat(t *testing.T) {
	peerCA := newTestCA(t, "peer-ca")
	leaf, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanA}})
	pin := CertSPKISHA256(leaf)
	if pin != keyPin(nodeKeyA) || !ValidSPKIPin(pin) {
		t.Fatalf("pin %q", pin)
	}
	for _, bad := range []string{"", pin[:63], pin + "0", "sha256:" + pin[7:], "AB" + pin[2:], " " + pin[1:], "ab:" + pin[3:], "zz" + pin[2:]} {
		if ValidSPKIPin(bad) {
			t.Errorf("%q must be invalid", bad)
		}
	}
	if MatchSPKIPin(leaf, nil) || MatchSPKIPin(leaf, []string{}) || MatchSPKIPin(leaf, []string{pin, pin, pin}) {
		t.Error("pin sets outside 1..2 must never match")
	}
	if !MatchSPKIPin(leaf, []string{keyPin(freshKey()), pin}) {
		t.Error("second pin must match")
	}
}

func TestAuthenticateDevicePeerSPKIPinAndEKU(t *testing.T) {
	peerCA := newTestCA(t, "peer-ca")
	cfg := devicePeerCfg(peerCA)

	// Same-key renewals (new serial and NotAfter, also from a renewed CA) are accepted.
	renewedCA := newTestCA(t, "peer-ca-renewed")
	roots := x509.NewCertPool()
	roots.AddCert(peerCA.cert)
	roots.AddCert(renewedCA.cert)
	renewCfg := cfg
	renewCfg.Roots = roots
	first, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	renewed, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, expiry: time.Now().Add(20 * time.Hour)})
	reissued, _, _, _ := renewedCA.issue(t, leafOpts{dns: []string{sanB}})
	for name, c := range map[string]*x509.Certificate{"first": first, "renewed": renewed, "renewed CA": reissued} {
		if p, out := authenticateDevicePeer(renewCfg, reqWithCert(attachPath, c)); out != devicePeerOK || p.DevicePeerID != "node-b" {
			t.Errorf("same-key %s: %v %+v", name, out, p)
		}
	}
	if first.SerialNumber.Cmp(renewed.SerialNumber) == 0 {
		t.Fatal("renewal must have a new serial")
	}

	rekeyed, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, key: freshKey()})
	dualUse, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}})
	anyEKU, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	unknownEKU, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, unknownEKU: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1}}})
	otherKeyB, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, key: nodeKeyA})
	otherKeyA, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanA}, key: nodeKeyB})
	for name, c := range map[string]*x509.Certificate{
		"valid same-SAN rekeyed leaf":          rekeyed,
		"dual-use serverAuth+clientAuth":       dualUse,
		"any EKU":                              anyEKU,
		"unknown extra EKU":                    unknownEKU,
		"node-a's pinned key under node-b SAN": otherKeyB,
		"node-b's pinned key under node-a SAN": otherKeyA,
	} {
		if _, out := authenticateDevicePeer(cfg, reqWithCert(attachPath, c)); out != devicePeerRejected {
			t.Errorf("%s: outcome %v, want rejected", name, out)
		}
	}

	// An incomplete pin map fails closed: never CA-only.
	for name, pins := range map[string][]string{"missing": nil, "empty": {}, "three": {keyPin(nodeKeyB), keyPin(freshKey()), keyPin(freshKey())}, "invalid": {"SHA256:x"}} {
		c := devicePeerCfg(peerCA)
		if pins == nil {
			delete(c.NodeToSPKIs, "node-b")
		} else {
			c.NodeToSPKIs["node-b"] = pins
		}
		if _, out := authenticateDevicePeer(c, reqWithCert(attachPath, first)); out != devicePeerRejected {
			t.Errorf("%s pins: outcome %v, want rejected", name, out)
		}
	}

	// Overlap: both pinned keys of a node are accepted.
	key2 := freshKey()
	overlap := devicePeerCfg(peerCA)
	overlap.NodeToSPKIs["node-b"] = []string{keyPin(nodeKeyB), keyPin(key2)}
	second, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, key: key2})
	for name, c := range map[string]*x509.Certificate{"old key": first, "new key": second} {
		if _, out := authenticateDevicePeer(overlap, reqWithCert(attachPath, c)); out != devicePeerOK {
			t.Errorf("overlap %s: %v", name, out)
		}
	}

	// A rekeyed cert with a valid peer token is refused (401), never falling through.
	mw := Middleware(MiddlewareConfig{MTLS: MTLSConfig{Enabled: true}, PeerToken: "tok", DevicePeers: cfg}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, p := range []string{attachPath, "/v1/vms"} {
		r := reqWithCert(p, rekeyed)
		r.Header.Set(HeaderPeerToken, "tok")
		w := httptest.NewRecorder()
		mw.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("rekeyed %s: got %d, want 401", p, w.Code)
		}
	}
}

func TestDevicePeerIdentityPinsEKUAndPartialReload(t *testing.T) {
	peerCA := newTestCA(t, "peer-ca")
	pinA := keyPin(nodeKeyA)
	key2 := freshKey()
	pin2 := keyPin(key2)
	_, _, goodC, goodK := peerCA.issue(t, leafOpts{dns: []string{sanA}})
	_, _, dualC, dualK := peerCA.issue(t, leafOpts{dns: []string{sanA}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}})
	_, _, anyC, anyK := peerCA.issue(t, leafOpts{dns: []string{sanA}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	_, _, unpinnedC, unpinnedK := peerCA.issue(t, leafOpts{dns: []string{sanA}, key: freshKey()})
	_, _, otherC, otherK := peerCA.issue(t, leafOpts{dns: []string{sanA}, key: nodeKeyB})
	_, _, newC, newK := peerCA.issue(t, leafOpts{dns: []string{sanA}, key: key2})

	cfgFor := func(f identityFiles, pins ...string) DevicePeerIdentityConfig {
		return DevicePeerIdentityConfig{CertFile: f.cert, KeyFile: f.key, Roots: peerCA.pool, DNSSAN: sanA, AllowedSPKISHA256: pins}
	}
	type startup struct {
		c, k []byte
		pins []string
	}
	for name, s := range map[string]startup{
		"dual-use EKU":          {dualC, dualK, []string{pinA}},
		"any EKU":               {anyC, anyK, []string{pinA}},
		"unpinned key":          {unpinnedC, unpinnedK, []string{pinA}},
		"another node's key":    {otherC, otherK, []string{pinA}},
		"no pins configured":    {goodC, goodK, nil},
		"three pins configured": {goodC, goodK, []string{pinA, pin2, keyPin(freshKey())}},
	} {
		f := writeIdentity(t, t.TempDir(), s.c, s.k)
		if _, err := NewDevicePeerIdentity(cfgFor(f, s.pins...)); err == nil {
			t.Errorf("startup with %s must fail", name)
		}
	}

	// Overlap rotation from key A to key 2.
	f := writeIdentity(t, t.TempDir(), goodC, goodK)
	id, err := NewDevicePeerIdentity(cfgFor(f, pinA, pin2))
	if err != nil {
		t.Fatal(err)
	}
	g0 := id.Generation()
	rotate(t, f, newC, newK)
	got, err := id.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("rotation to second pinned key: %v", err)
	}
	if leaf, _ := x509.ParseCertificate(got.Certificate[0]); CertSPKISHA256(leaf) != pin2 {
		t.Fatal("rotation must serve the new key")
	}
	if id.Generation() == g0 {
		t.Fatal("rotation must change the generation")
	}

	// Partial reloads fail closed until a valid pinned pair is in place.
	touch := func(p string) {
		later := time.Now().Add(time.Duration(nextSerial().Int64()) * time.Second)
		_ = os.Chtimes(p, later, later)
	}
	writeFile(t, f.dir, "dp.crt", goodC) // new cert, old (key 2) key
	touch(f.cert)
	if _, err := id.GetClientCertificate(nil); err == nil {
		t.Fatal("cert/key mismatch must fail closed")
	}
	for name, pair := range map[string][2][]byte{"unpinned valid cert": {unpinnedC, unpinnedK}, "dual-use cert": {dualC, dualK}, "other node's key": {otherC, otherK}} {
		rotate(t, f, pair[0], pair[1])
		if _, err := id.GetClientCertificate(nil); err == nil {
			t.Errorf("reload to %s must fail closed", name)
		}
		if err := id.Check(); err == nil {
			t.Errorf("%s: Check must keep failing", name)
		}
	}
	rotate(t, f, newC, newK)
	if _, err := id.GetClientCertificate(nil); err != nil {
		t.Fatalf("recovery: %v", err)
	}
}

// pinnedServer is a TLS 1.3 device-peer listener whose DevicePeerConfig can be
// swapped between requests; it counts new connections and records resumption.
func pinnedServer(t *testing.T, peerCA *testCA, cur *atomic.Pointer[DevicePeerConfig], conns *atomic.Int64, resumed *atomic.Bool) *httptest.Server {
	t.Helper()
	_, _, sc, sk := peerCA.issue(t, leafOpts{dns: []string{"node-a.example.net"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	pair, err := tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.TLS.DidResume {
			resumed.Store(true)
		}
		Middleware(MiddlewareConfig{MTLS: MTLSConfig{Enabled: true}, PeerToken: "tok", DevicePeers: *cur.Load()}, ok).ServeHTTP(w, r)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: peerCA.pool, ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func statusOf(t *testing.T, c *http.Client, url string) int {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestDevicePeerTwoKeyRotationAndOldKeyRemoval(t *testing.T) {
	peerCA := newTestCA(t, "peer-ca")
	key2 := freshKey()
	pin1, pin2 := keyPin(nodeKeyB), keyPin(key2)
	overlap := devicePeerCfg(peerCA)
	overlap.NodeToSPKIs["node-b"] = []string{pin1, pin2}
	var cur atomic.Pointer[DevicePeerConfig]
	cur.Store(&overlap)
	var conns atomic.Int64
	var resumed atomic.Bool
	srv := pinnedServer(t, peerCA, &cur, &conns, &resumed)
	url := srv.URL + "/v1/peer/remote-devices/query"

	_, _, c1, k1 := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	_, _, c2, k2 := peerCA.issue(t, leafOpts{dns: []string{sanB}, key: key2})
	newClient := func(c, k []byte) (*http.Client, *DevicePeerTransport, identityFiles) {
		f := writeIdentity(t, t.TempDir(), c, k)
		id, err := NewDevicePeerIdentity(DevicePeerIdentityConfig{CertFile: f.cert, KeyFile: f.key, Roots: peerCA.pool, DNSSAN: sanB, AllowedSPKISHA256: []string{pin1, pin2}})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := NewDevicePeerTransport(id, peerCA.pool, []DevicePeerEndpoint{{URL: srv.URL, ServerName: "node-a.example.net"}})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: rt}, rt, f
	}

	// Overlap: the client rotates from key 1 to key 2; idle connections are
	// closed so the next call handshakes with key 2.
	client, rt, f := newClient(c1, k1)
	if u, err := neturl.Parse(srv.URL); err != nil {
		t.Fatal(err)
	} else if tc, err := rt.TLSConfigFor(u); err != nil || tc.ClientSessionCache != nil {
		t.Fatalf("device-peer transport must not cache TLS sessions: %v", err)
	}
	if s := statusOf(t, client, url); s != http.StatusOK {
		t.Fatalf("key 1 during overlap: %d", s)
	}
	if s := statusOf(t, client, url); s != http.StatusOK || conns.Load() != 1 {
		t.Fatalf("keep-alive reuse: %d conns=%d", s, conns.Load())
	}
	rotate(t, f, c2, k2)
	if s := statusOf(t, client, url); s != http.StatusOK {
		t.Fatalf("key 2 after rotation: %d", s)
	}
	if conns.Load() != 2 {
		t.Fatalf("rotation must force a fresh handshake, conns=%d", conns.Load())
	}

	// A second client still on key 1 holds a keep-alive connection.
	old, oldRT, _ := newClient(c1, k1)
	if s := statusOf(t, old, url); s != http.StatusOK {
		t.Fatalf("old key during overlap: %d", s)
	}
	before := conns.Load()

	// Removal: the verifier drops pin 1.
	removed := devicePeerCfg(peerCA)
	removed.NodeToSPKIs["node-b"] = []string{pin2}
	cur.Store(&removed)
	if s := statusOf(t, old, url); s != http.StatusUnauthorized {
		t.Fatalf("old key on a reused keep-alive connection: %d, want 401", s)
	}
	if conns.Load() != before {
		t.Fatalf("expected the keep-alive connection to be reused")
	}
	oldRT.CloseIdleConnections()
	if s := statusOf(t, old, url); s != http.StatusUnauthorized {
		t.Fatalf("old key on a fresh handshake: %d, want 401", s)
	}
	if s := statusOf(t, client, url); s != http.StatusOK {
		t.Fatalf("new key after removal: %d", s)
	}

	// TLS 1.3 session resumption with the old key is refused too.
	cur.Store(&overlap)
	pair1, err := tls.X509KeyPair(c1, k1)
	if err != nil {
		t.Fatal(err)
	}
	resuming := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: peerCA.pool, ServerName: "node-a.example.net",
		Certificates: []tls.Certificate{pair1}, ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}}}
	if s := statusOf(t, resuming, url); s != http.StatusOK {
		t.Fatalf("old key, first full handshake: %d", s)
	}
	cur.Store(&removed)
	resumed.Store(false)
	if s := statusOf(t, resuming, url); s != http.StatusUnauthorized {
		t.Fatalf("old key on a resumed session: %d, want 401", s)
	}
	if !resumed.Load() {
		t.Fatal("expected the second connection to resume the TLS session")
	}

	// Server restart with only pin 2: the old key is refused, the new key works.
	srv.Close()
	srv2 := pinnedServer(t, peerCA, &cur, &conns, &resumed)
	pair2, _ := tls.X509KeyPair(c2, k2)
	for name, want := range map[string]struct {
		pair tls.Certificate
		code int
	}{"old key": {pair1, http.StatusUnauthorized}, "new key": {pair2, http.StatusOK}} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: peerCA.pool, ServerName: "node-a.example.net", Certificates: []tls.Certificate{want.pair}}}}
		if s := statusOf(t, c, srv2.URL+"/v1/peer/remote-devices/query"); s != want.code {
			t.Errorf("after restart, %s: %d, want %d", name, s, want.code)
		}
	}
}
