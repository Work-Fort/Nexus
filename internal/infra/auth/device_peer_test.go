// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  []byte
}

var serial int64 = 100

func nextSerial() *big.Int { serial++; return big.NewInt(serial) }

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

type leafOpts struct {
	cn     string
	dns    []string
	ips    []net.IP
	emails []string
	uris   []*url.URL
	eku    []x509.ExtKeyUsage
	// unknownEKU adds unrecognized Extended Key Usage OIDs.
	unknownEKU []asn1.ObjectIdentifier
	// key is the leaf key; nil picks the pinned node key for a single sanA/sanB
	// DNS SAN and a fresh key otherwise.
	key    *ecdsa.PrivateKey
	expiry time.Time
}

func (ca *testCA) issue(t *testing.T, o leafOpts) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key := o.key
	if key == nil && len(o.dns) == 1 {
		switch NormalizeDNSName(o.dns[0]) {
		case sanA:
			key = nodeKeyA
		case sanB:
			key = nodeKeyB
		}
	}
	if key == nil {
		key = freshKey()
	}
	if o.eku == nil {
		o.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if o.expiry.IsZero() {
		o.expiry = time.Now().Add(12 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: o.cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: o.expiry,
		DNSNames: o.dns, IPAddresses: o.ips, EmailAddresses: o.emails, URIs: o.uris,
		ExtKeyUsage: o.eku, UnknownExtKeyUsage: o.unknownEKU, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kb, _ := x509.MarshalECPrivateKey(key)
	return c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func writeFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func reqWithCert(path string, chain ...*x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: chain}
	if len(chain) > 0 {
		r.TLS.VerifiedChains = [][]*x509.Certificate{chain}
	}
	return r
}

const (
	sanA = "nexus-peer-node-a.example.net"
	sanB = "nexus-peer-node-b.example.net"
)

func freshKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// nodeKeyA and nodeKeyB are the pinned device-peer keys of node-a and node-b.
var nodeKeyA, nodeKeyB = freshKey(), freshKey()

// keyPin is the SPKI SHA-256 pin of key's public key.
func keyPin(key *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	return CertSPKISHA256(&x509.Certificate{RawSubjectPublicKeyInfo: der})
}

func devicePeerCfg(peerCA *testCA) DevicePeerConfig {
	return DevicePeerConfig{
		Enabled:     true,
		Roots:       peerCA.pool,
		SANToNode:   map[string]string{sanA: "node-a", sanB: "node-b"},
		SANSuffix:   "agents.example.net",
		NodeToSPKIs: map[string][]string{"node-a": {keyPin(nodeKeyA)}, "node-b": {keyPin(nodeKeyB)}},
	}
}

func TestAuthenticateDevicePeerIssuerAndSAN(t *testing.T) {
	peerCA, agentsCA := newTestCA(t, "peer-ca"), newTestCA(t, "agents-ca")
	cfg := devicePeerCfg(peerCA)
	good, _, _, _ := peerCA.issue(t, leafOpts{cn: "x", dns: []string{"Nexus-Peer-Node-B.example.net."}})
	p, out := authenticateDevicePeer(cfg, reqWithCert("/v1/peer/remote-devices/attach", good))
	if out != devicePeerOK || p.DevicePeerID != "node-b" || p.AuthMethod != AuthMethodDevicePeer || p.Subject != "" || p.PeerID != "" || p.Groups != nil {
		t.Fatalf("good cert: %+v %v", p, out)
	}
	if !p.IsDevicePeer() || p.IsClusterPeer() {
		t.Fatalf("device peer must not be a cluster peer")
	}

	wrongCA, _, _, _ := agentsCA.issue(t, leafOpts{dns: []string{sanB}})
	noSAN, _, _, _ := peerCA.issue(t, leafOpts{cn: sanB})
	twoSAN, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB, "other.example.net"}})
	ipSAN, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, ips: []net.IP{net.ParseIP("10.0.0.2")}})
	uriSAN, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, uris: []*url.URL{{Scheme: "spiffe", Host: "x"}}})
	emailSAN, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, emails: []string{"a@example.net"}})
	unmapped, _, _, _ := peerCA.issue(t, leafOpts{cn: "node-c", dns: []string{"nexus-peer-node-c.example.net"}})
	noClientEKU, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	expired, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}, expiry: time.Now().Add(-time.Minute)})
	for name, c := range map[string]*x509.Certificate{
		"mapped SAN from another CA trusted by the listener": wrongCA,
		"CN only (no CN fallback)":                           noSAN,
		"two DNS SANs":                                       twoSAN,
		"extra IP SAN":                                       ipSAN,
		"extra URI SAN":                                      uriSAN,
		"extra email SAN":                                    emailSAN,
		"unmapped cert from peer CA":                         unmapped,
		"no client auth EKU":                                 noClientEKU,
		"expired":                                            expired,
	} {
		if _, out := authenticateDevicePeer(cfg, reqWithCert("/v1/peer/remote-devices/attach", c)); out != devicePeerRejected {
			t.Errorf("%s: outcome %v, want rejected (no fallthrough)", name, out)
		}
	}

	agent, _, _, _ := agentsCA.issue(t, leafOpts{dns: []string{"worker.agents.example.net"}})
	if _, out := authenticateDevicePeer(cfg, reqWithCert("/x", agent)); out != devicePeerNone {
		t.Errorf("agent cert must be left to agent auth, got %v", out)
	}
	agentFromPeerCA, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB, "worker.agents.example.net"}})
	if _, out := authenticateDevicePeer(cfg, reqWithCert("/x", agentFromPeerCA)); out != devicePeerNone {
		t.Errorf("san_suffix cert is never a device peer, got %v", out)
	}
	legacyNode, _, _, _ := agentsCA.issue(t, leafOpts{cn: "node-b"})
	if _, out := authenticateDevicePeer(cfg, reqWithCert("/x", legacyNode)); out != devicePeerNone {
		t.Errorf("legacy node cert from other CA is not a device-peer candidate, got %v", out)
	}
	disabled := cfg
	disabled.Enabled = false
	if _, out := authenticateDevicePeer(disabled, reqWithCert("/x", good)); out != devicePeerNone {
		t.Errorf("disabled config must not authenticate")
	}
}

// TestMiddlewareDevicePeerFence proves a device-peer principal reaches only
// /v1/peer/remote-devices/, even with no policy or a wildcard policy, and
// that a rejected device-peer candidate never falls through to cluster:peers
// or the peer token.
func TestMiddlewareDevicePeerFence(t *testing.T) {
	peerCA, agentsCA := newTestCA(t, "peer-ca"), newTestCA(t, "agents-ca")
	good, _, _, _ := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	wildcard, err := ParsePolicy([]byte(`{"acls":[{"action":"allow","src":["*"],"methods":["*"],"paths":["*"]}],"nexus":[{"principals":["*"],"capabilities":["anything"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var seen Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	for name, pol := range map[string]*PolicyEngine{"no policy": nil, "wildcard policy": wildcard} {
		mw := Middleware(MiddlewareConfig{MTLS: MTLSConfig{Enabled: true}, Policy: pol, PeerToken: "tok", DevicePeers: devicePeerCfg(peerCA), BootstrapAdmins: []string{"*", ""}}, next)
		for _, p := range []string{"/v1/vms", "/v1/jobs", "/v1/drives", "/v1/raft/msg", "/v1/gossip/push", "/v1/admin/policy", "/v1/policy/shared", "/v1/remote-devices", "/v1/node/status", "/v1/webhooks", "/v1/peer/remote-devices", "/v1/peer/remote-devices/../../vms", "/v1/peer/other"} {
			w := httptest.NewRecorder()
			mw.ServeHTTP(w, reqWithCert(p, good))
			if w.Code != http.StatusForbidden {
				t.Errorf("%s %s: got %d, want 403", name, p, w.Code)
			}
		}
		for _, p := range []string{"/v1/peer/remote-devices/attach", "/v1/peer/remote-devices/leases/l1/stream", "/v1/peer/remote-devices/query"} {
			w := httptest.NewRecorder()
			mw.ServeHTTP(w, reqWithCert(p, good))
			if w.Code != http.StatusNoContent || seen.DevicePeerID != "node-b" {
				t.Errorf("%s %s: got %d %+v", name, p, w.Code, seen)
			}
		}
		// A mapped SAN from the agents CA plus a valid peer token: refused, no fallthrough.
		forged, _, _, _ := agentsCA.issue(t, leafOpts{cn: "node-b", dns: []string{sanB}})
		r := reqWithCert("/v1/vms", forged)
		r.Header.Set(HeaderPeerToken, "tok")
		w := httptest.NewRecorder()
		mw.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s forged: got %d, want 401", name, w.Code)
		}
	}
	if ok, _ := wildcard.Evaluate(Principal{AuthMethod: AuthMethodDevicePeer, DevicePeerID: "node-b"}, "GET", "/v1/peer/remote-devices/query"); ok {
		t.Error("policy must never grant a device peer")
	}
	if ok, _ := wildcard.CheckCapability(Principal{AuthMethod: AuthMethodDevicePeer, DevicePeerID: "node-b"}, "anything"); ok {
		t.Error("capability must never be granted to a device peer")
	}
	if IsBootstrapAdmin([]string{"node-b", "*"}, Principal{AuthMethod: AuthMethodDevicePeer, DevicePeerID: "node-b"}) {
		t.Error("device peer is never a bootstrap admin")
	}
}

type identityFiles struct {
	dir, cert, key string
}

func writeIdentity(t *testing.T, dir string, certPEM, keyPEM []byte) identityFiles {
	return identityFiles{dir: dir, cert: writeFile(t, dir, "dp.crt", certPEM), key: writeFile(t, dir, "dp.key", keyPEM)}
}

func rotate(t *testing.T, f identityFiles, certPEM, keyPEM []byte) {
	t.Helper()
	writeFile(t, f.dir, "dp.crt", certPEM)
	writeFile(t, f.dir, "dp.key", keyPEM)
	later := time.Now().Add(time.Duration(nextSerial().Int64()) * time.Second)
	_ = os.Chtimes(f.cert, later, later)
	_ = os.Chtimes(f.key, later, later)
}

func TestDevicePeerIdentityValidationAndRotation(t *testing.T) {
	peerCA, otherCA := newTestCA(t, "peer-ca"), newTestCA(t, "other-ca")
	dir := t.TempDir()
	_, serverKey, serverPEM, _ := otherCA.issue(t, leafOpts{dns: []string{"node-a.example.net"}})
	serverFile := writeFile(t, dir, "server.crt", serverPEM)
	_, _, c1, k1 := peerCA.issue(t, leafOpts{dns: []string{sanA}})
	f := writeIdentity(t, dir, c1, k1)
	cfg := DevicePeerIdentityConfig{CertFile: f.cert, KeyFile: f.key, Roots: peerCA.pool, DNSSAN: sanA, AllowedSPKISHA256: []string{keyPin(nodeKeyA)}, ForbiddenCertFiles: []string{serverFile, filepath.Join(dir, "missing.crt")}}
	id, err := NewDevicePeerIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Check(); err != nil {
		t.Fatal(err)
	}

	// Startup refusals.
	_, _, wrongSAN, wrongSANKey := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	_, _, wrongCA, wrongCAKey := otherCA.issue(t, leafOpts{dns: []string{sanA}})
	_, _, reused, reusedKey := peerCA.issue(t, leafOpts{dns: []string{sanA}, key: serverKey})
	_, _, twoSAN, twoSANKey := peerCA.issue(t, leafOpts{dns: []string{sanA, "x.example.net"}})
	for name, pair := range map[string][2][]byte{
		"wrong SAN": {wrongSAN, wrongSANKey}, "wrong issuer": {wrongCA, wrongCAKey},
		"reused server key": {reused, reusedKey}, "two SANs": {twoSAN, twoSANKey},
	} {
		d := t.TempDir()
		ff := writeIdentity(t, d, pair[0], pair[1])
		c := cfg
		c.CertFile, c.KeyFile = ff.cert, ff.key
		if _, err := NewDevicePeerIdentity(c); err == nil {
			t.Errorf("startup with %s must fail", name)
		}
	}

	// Live rotation to a new valid cert succeeds without restart.
	_, _, c2, k2 := peerCA.issue(t, leafOpts{dns: []string{sanA}})
	rotate(t, f, c2, k2)
	got, err := id.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("valid rotation: %v", err)
	}
	if leaf, _ := x509.ParseCertificate(got.Certificate[0]); !strings.Contains(string(c2), "") || leaf == nil {
		t.Fatal("no leaf")
	}
	// Rotations to bad certs fail closed.
	for name, pair := range map[string][2][]byte{
		"wrong SAN": {wrongSAN, wrongSANKey}, "wrong issuer": {wrongCA, wrongCAKey}, "reused server key": {reused, reusedKey},
	} {
		rotate(t, f, pair[0], pair[1])
		if _, err := id.GetClientCertificate(nil); err == nil {
			t.Errorf("rotation to %s must fail closed", name)
		}
	}
	rotate(t, f, c2, k2)
	if _, err := id.GetClientCertificate(nil); err != nil {
		t.Fatalf("recovery after a valid rotation: %v", err)
	}
}

// devicePeerNode is a TLS test server on 127.0.0.1 that authenticates with
// Middleware (device peers + legacy mTLS + peer token) on a listener trusting
// both the peer CA and the agents CA.
func devicePeerServer(t *testing.T, peerCA, agentsCA *testCA, serverDNS string, h http.Handler) *httptest.Server {
	t.Helper()
	return devicePeerServerH2(t, peerCA, agentsCA, serverDNS, h, false)
}

// devicePeerServerH2 is devicePeerServer with HTTP/2 optionally enabled.
func devicePeerServerH2(t *testing.T, peerCA, agentsCA *testCA, serverDNS string, h http.Handler, h2 bool) *httptest.Server {
	t.Helper()
	_, _, sc, sk := peerCA.issue(t, leafOpts{dns: []string{serverDNS}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	pair, err := tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	both := x509.NewCertPool()
	both.AddCert(peerCA.cert)
	both.AddCert(agentsCA.cert)
	srv := httptest.NewUnstartedServer(Middleware(MiddlewareConfig{MTLS: MTLSConfig{Enabled: true}, PeerToken: "tok", DevicePeers: devicePeerCfg(peerCA)}, h))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: both, ClientAuth: tls.VerifyClientCertIfGiven}
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestDevicePeerTransportRealMTLS(t *testing.T) {
	peerCA, agentsCA := newTestCA(t, "peer-ca"), newTestCA(t, "agents-ca")
	var got Principal
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = PrincipalFromContext(r.Context())
		if r.Header.Get("Authorization") != "" || r.Header.Get(HeaderPeerToken) != "" {
			http.Error(w, "secret leaked", http.StatusTeapot)
			return
		}
		if r.URL.Path == "/v1/peer/remote-devices/redirect" {
			http.Redirect(w, r, "https://elsewhere.example.net/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := devicePeerServer(t, peerCA, agentsCA, "node-a.example.net", h)
	dir := t.TempDir()
	_, _, cb, kb := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	f := writeIdentity(t, dir, cb, kb)
	id, err := NewDevicePeerIdentity(DevicePeerIdentityConfig{CertFile: f.cert, KeyFile: f.key, Roots: peerCA.pool, DNSSAN: sanB, AllowedSPKISHA256: []string{keyPin(nodeKeyB)}})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewDevicePeerTransport(id, peerCA.pool, []DevicePeerEndpoint{{URL: srv.URL, ServerName: "node-a.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: rt, CheckRedirect: NoRedirect}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/peer/remote-devices/attach", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || got.DevicePeerID != "node-b" || got.AuthMethod != AuthMethodDevicePeer {
		t.Fatalf("attach over device-peer mTLS: %d %+v", resp.StatusCode, got)
	}
	// Fence over the wire.
	resp, err = client.Get(srv.URL + "/v1/vms")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/v1/vms with device-peer cert: %d", resp.StatusCode)
	}
	// Redirects are refused, never followed.
	_, err = client.Get(srv.URL + "/v1/peer/remote-devices/redirect")
	if !errors.Is(err, ErrDevicePeerRedirect) {
		t.Fatalf("redirect: %v", err)
	}
	// Unconfigured hosts and plain http are refused without dialing.
	if _, err := client.Get("http://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/peer/remote-devices/query"); !errors.Is(err, ErrDevicePeerEndpoint) {
		t.Fatalf("http endpoint: %v", err)
	}
	if _, err := client.Get("https://127.0.0.2:1/v1/peer/remote-devices/query"); !errors.Is(err, ErrDevicePeerEndpoint) {
		t.Fatalf("unconfigured endpoint: %v", err)
	}
	// Server SAN mismatch fails closed.
	bad, err := NewDevicePeerTransport(id, peerCA.pool, []DevicePeerEndpoint{{URL: srv.URL, ServerName: "node-z.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: bad}).Get(srv.URL + "/v1/peer/remote-devices/query"); err == nil {
		t.Fatal("server name mismatch must fail")
	}
	// A server cert from a CA outside server roots fails closed.
	untrusted, err := NewDevicePeerTransport(id, agentsCA.pool, []DevicePeerEndpoint{{URL: srv.URL, ServerName: "node-a.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: untrusted}).Get(srv.URL + "/v1/peer/remote-devices/query"); err == nil {
		t.Fatal("untrusted server must fail")
	}
	if _, err := NewDevicePeerTransport(id, peerCA.pool, []DevicePeerEndpoint{{URL: "http://node-a.example.net:8377"}}); err == nil {
		t.Fatal("http endpoint must be refused at build")
	}
}

// TestDevicePeerTLSConfigForForcesHTTP11 checks that TLSConfigFor offers only
// ALPN http/1.1, also after RoundTrip ran over HTTP/2 and net/http added "h2"
// to the endpoint transport's shared TLS config.
func TestDevicePeerTLSConfigForForcesHTTP11(t *testing.T) {
	peerCA, agentsCA := newTestCA(t, "peer-ca"), newTestCA(t, "agents-ca")
	var proto int
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.ProtoMajor
		w.WriteHeader(http.StatusOK)
	})
	srv := devicePeerServerH2(t, peerCA, agentsCA, "node-a.example.net", h, true)
	dir := t.TempDir()
	_, _, cb, kb := peerCA.issue(t, leafOpts{dns: []string{sanB}})
	f := writeIdentity(t, dir, cb, kb)
	id, err := NewDevicePeerIdentity(DevicePeerIdentityConfig{CertFile: f.cert, KeyFile: f.key, Roots: peerCA.pool, DNSSAN: sanB, AllowedSPKISHA256: []string{keyPin(nodeKeyB)}})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewDevicePeerTransport(id, peerCA.pool, []DevicePeerEndpoint{{URL: srv.URL, ServerName: "node-a.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	wss, _ := url.Parse("wss://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/peer/remote-devices/leases/l1/stream")
	check := func(when string) {
		t.Helper()
		cfg, err := rt.TLSConfigFor(wss)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
			t.Fatalf("%s: NextProtos = %q, want [http/1.1]", when, cfg.NextProtos)
		}
	}
	check("before any request")
	client := &http.Client{Transport: rt, CheckRedirect: NoRedirect}
	resp, err := client.Post(srv.URL+"/v1/peer/remote-devices/attach", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || proto != 2 {
		t.Fatalf("RoundTrip: status %d proto %d server proto %d, want 200 over HTTP/2", resp.StatusCode, resp.ProtoMajor, proto)
	}
	check("after an HTTP/2 RoundTrip")
}
