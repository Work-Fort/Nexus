// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

type mtlsCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

var mtlsSerial atomic.Int64

func newMTLSCA(t *testing.T, name string) *mtlsCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(mtlsSerial.Add(1)), Subject: pkix.Name{CommonName: name},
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
	return &mtlsCA{cert: c, key: key, pool: pool}
}

// issue returns PEM cert and key for a leaf with dns SANs and eku.
func (ca *mtlsCA) issue(t *testing.T, dns []string, eku ...x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if len(dns) == 1 && mtlsNodeKeys[dns[0]] != nil {
		key = mtlsNodeKeys[dns[0]] // pinned device-peer key of that node
	}
	if len(dns) == 1 && mtlsNodeKeys[dns[0]] != nil {
		key = mtlsNodeKeys[dns[0]] // pinned device-peer key of that node
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(mtlsSerial.Add(1)),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour),
		DNSNames: dns, ExtKeyUsage: eku, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

const (
	mtlsSANA = "nexus-peer-node-a.example.net"
	mtlsSANB = "nexus-peer-node-b.example.net"
	mtlsSANC = "nexus-peer-node-c.example.net"
)

// deviceNode is one node of the two-way test: a real TLS 1.3 server whose
// listener trusts both the peer CA and the agents CA, wrapped in
// auth.Middleware with remote_device_peers on, and a forwarder dialing the
// other nodes over the dedicated device-peer transport.
type deviceNode struct {
	id  string
	srv *httptest.Server
	fwd *clusterVMForwarder

	mu    sync.Mutex
	seen  []string // "<path> <DevicePeerID>" per authenticated request
	h2    int      // authenticated non-stream requests served over HTTP/2
	other int      // authenticated non-stream requests served over HTTP/1.x
}

func (n *deviceNode) protos() (h2, other int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.h2, n.other
}

func (n *deviceNode) record(path, peer string) {
	n.mu.Lock()
	n.seen = append(n.seen, path+" "+peer)
	n.mu.Unlock()
}

func (n *deviceNode) saw(path, peer string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range n.seen {
		if s == path+" "+peer {
			return true
		}
	}
	return false
}

// handler mirrors the peer routes' identity check: a claimed origin node must
// be the verified device-peer identity, else 403 UNAUTHORIZED_PEER; the
// stream route upgrades to a WebSocket and echoes.
func (n *deviceNode) handler() http.Handler {
	up := websocket.Upgrader{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.PrincipalFromContext(r.Context())
		if !ok || !p.IsDevicePeer() {
			http.Error(w, "not a device peer", http.StatusForbidden)
			return
		}
		if r.Header.Get(auth.HeaderPeerToken) != "" || r.Header.Get("Authorization") != "" {
			http.Error(w, "peer token sent", http.StatusTeapot)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/stream") {
			c, err := up.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			n.record(r.URL.Path, p.DevicePeerID)
			defer func() { _ = c.Close() }()
			mt, msg, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, append([]byte(n.id+":"), msg...))
			}
			return
		}
		var body struct {
			Origin string `json:"origin_node_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Origin != "" && body.Origin != p.DevicePeerID {
			http.Error(w, `{"code":"UNAUTHORIZED_PEER"}`, http.StatusForbidden)
			return
		}
		n.record(r.URL.Path, p.DevicePeerID)
		n.mu.Lock()
		if r.ProtoMajor == 2 {
			n.h2++
		} else {
			n.other++
		}
		n.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

func writePEM(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDevicePeerTwoWayRealMTLS runs two nodes over real per-node mTLS in both
// directions (HTTP and WebSocket) through clusterVMForwarder, with a third
// node's identity, an agents-CA cert carrying a mapped SAN, and a directory
// refresh of the legacy pool as negative cases.
func mtlsKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// mtlsNodeKeys are the pinned device-peer keys by DNS SAN.
var mtlsNodeKeys = map[string]*ecdsa.PrivateKey{mtlsSANA: mtlsKey(), mtlsSANB: mtlsKey(), mtlsSANC: mtlsKey()}

func mtlsPin(san string) string {
	der, err := x509.MarshalPKIXPublicKey(&mtlsNodeKeys[san].PublicKey)
	if err != nil {
		panic(err)
	}
	return auth.CertSPKISHA256(&x509.Certificate{RawSubjectPublicKeyInfo: der})
}

func TestDevicePeerTwoWayRealMTLS(t *testing.T) {
	peerCA, agentsCA := newMTLSCA(t, "peer-ca"), newMTLSCA(t, "agents-ca")
	listenerCAs := x509.NewCertPool()
	listenerCAs.AddCert(peerCA.cert)
	listenerCAs.AddCert(agentsCA.cert)
	sanToNode := map[string]string{mtlsSANA: "node-a", mtlsSANB: "node-b", mtlsSANC: "node-c"}
	dpCfg := auth.DevicePeerConfig{Enabled: true, Roots: peerCA.pool, SANToNode: sanToNode, SANSuffix: "agents.example.net",
		NodeToSPKIs: map[string][]string{"node-a": {mtlsPin(mtlsSANA)}, "node-b": {mtlsPin(mtlsSANB)}, "node-c": {mtlsPin(mtlsSANC)}}}

	nodes := map[string]*deviceNode{}
	serverNames := map[string]string{"node-a": "node-a.example.net", "node-b": "node-b.example.net"}
	for _, id := range []string{"node-a", "node-b"} {
		n := &deviceNode{id: id}
		sc, sk := peerCA.issue(t, []string{serverNames[id]}, x509.ExtKeyUsageServerAuth)
		pair, err := tls.X509KeyPair(sc, sk)
		if err != nil {
			t.Fatal(err)
		}
		n.srv = httptest.NewUnstartedServer(auth.Middleware(auth.MiddlewareConfig{
			MTLS: auth.MTLSConfig{Enabled: true}, PeerToken: "tok", DevicePeers: dpCfg,
		}, n.handler()))
		n.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: listenerCAs, ClientAuth: tls.VerifyClientCertIfGiven}
		// HTTP/2 on, as on a live daemon: CallPeer negotiates h2 and net/http
		// adds "h2" to the shared TLS config, which WebSocket dials must not
		// inherit.
		n.srv.EnableHTTP2 = true
		n.srv.StartTLS()
		t.Cleanup(n.srv.Close)
		nodes[id] = n
	}

	sans := map[string]string{"node-a": mtlsSANA, "node-b": mtlsSANB}
	authOn := func() bool { return true }
	for _, id := range []string{"node-a", "node-b"} {
		other := "node-b"
		if id == "node-b" {
			other = "node-a"
		}
		dir := t.TempDir()
		cb, kb := peerCA.issue(t, []string{sans[id]}, x509.ExtKeyUsageClientAuth)
		ident, err := auth.NewDevicePeerIdentity(auth.DevicePeerIdentityConfig{
			CertFile: writePEM(t, dir, "c.pem", cb), KeyFile: writePEM(t, dir, "k.pem", kb),
			Roots: peerCA.pool, DNSSAN: sans[id], AllowedSPKISHA256: []string{mtlsPin(sans[id])},
		})
		if err != nil {
			t.Fatal(err)
		}
		url := nodes[other].srv.URL
		rt, err := auth.NewDevicePeerTransport(ident, peerCA.pool, []auth.DevicePeerEndpoint{{URL: url, ServerName: serverNames[other]}})
		if err != nil {
			t.Fatal(err)
		}
		f := newClusterVMForwarder()
		f.SetFSMForTest(id, nil)
		// The legacy pool and peer token must never carry device-peer calls.
		f.SetPool(transport.NewEndpointPool(map[string][]string{other: {"http://127.0.0.1:1"}}))
		f.SetTransport(auth.NewPeerTokenTransport(http.DefaultTransport, "tok"))
		f.SetDevicePeerTransport(transport.NewEndpointPool(map[string][]string{other: {url}}), rt, authOn)
		nodes[id].fwd = f
	}
	a, b := nodes["node-a"], nodes["node-b"]
	ctx := context.Background()

	call := func(from *deviceNode, to, method, path, origin string) int {
		t.Helper()
		var body []byte
		if origin != "" {
			body, _ = json.Marshal(map[string]string{"origin_node_id": origin, "target_node_id": origin})
		}
		_, code, err := from.fwd.CallPeer(ctx, to, method, path, body)
		if err != nil {
			t.Fatalf("%s -> %s %s %s: %v", from.id, to, method, path, err)
		}
		return code
	}

	// B -> A attach: A sees node-b.
	if code := call(b, "node-a", http.MethodPost, "/v1/peer/remote-devices/dev1/attach", "node-b"); code != http.StatusOK {
		t.Fatalf("B -> A attach: %d", code)
	}
	if !a.saw("/v1/peer/remote-devices/dev1/attach", "node-b") {
		t.Fatalf("A did not see node-b attach: %v", a.seen)
	}
	// B claiming node-c is refused.
	if code := call(b, "node-a", http.MethodPost, "/v1/peer/remote-devices/dev1/attach", "node-c"); code != http.StatusForbidden {
		t.Fatalf("B claiming node-c: %d", code)
	}
	// A -> B bridges (opposite direction): B sees node-a.
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		if code := call(a, "node-b", m, "/v1/peer/remote-devices/bridges", "node-a"); code != http.StatusOK {
			t.Fatalf("A -> B %s bridges: %d", m, code)
		}
	}
	if !b.saw("/v1/peer/remote-devices/bridges", "node-a") {
		t.Fatalf("B did not see node-a bridges: %v", b.seen)
	}
	// B -> A confirm and lease release.
	if code := call(b, "node-a", http.MethodPost, "/v1/peer/remote-devices/leases/l1/confirm", "node-b"); code != http.StatusOK {
		t.Fatalf("B -> A confirm: %d", code)
	}
	if code := call(b, "node-a", http.MethodDelete, "/v1/peer/remote-devices/leases/l1", ""); code != http.StatusOK {
		t.Fatalf("B -> A lease delete: %d", code)
	}
	// Every CallPeer above ran over HTTP/2 in both directions, before any
	// WebSocket dial.
	for _, n := range []*deviceNode{a, b} {
		if h2, other := n.protos(); h2 == 0 || other != 0 {
			t.Fatalf("%s CallPeer protocols: h2=%d other=%d, want HTTP/2 only", n.id, h2, other)
		}
	}
	// B -> A and A -> B WebSocket streams over real mTLS, no peer token,
	// forcing ALPN http/1.1 against the HTTP/2-enabled servers.
	for _, tc := range []struct {
		from *deviceNode
		to   *deviceNode
	}{{b, a}, {a, b}} {
		ws, err := tc.from.fwd.DialPeerWebSocket(ctx, tc.to.id, "/v1/peer/remote-devices/leases/l1/stream")
		if err != nil {
			t.Fatalf("%s -> %s stream: %v", tc.from.id, tc.to.id, err)
		}
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := ws.WriteMessage(websocket.BinaryMessage, []byte("ping")); err != nil {
			t.Fatal(err)
		}
		_, msg, err := ws.ReadMessage()
		_ = ws.Close()
		if err != nil || !bytes.Equal(msg, []byte(tc.to.id+":ping")) {
			t.Fatalf("%s -> %s stream echo: %q %v", tc.from.id, tc.to.id, msg, err)
		}
		if !tc.to.saw("/v1/peer/remote-devices/leases/l1/stream", tc.from.id) {
			t.Fatalf("%s did not see %s stream: %v", tc.to.id, tc.from.id, tc.to.seen)
		}
	}

	// A cert with A's mapped SAN signed by the agents CA (trusted by the
	// listener) is no device peer.
	ac, ak := agentsCA.issue(t, []string{mtlsSANB}, x509.ExtKeyUsageClientAuth)
	pair, err := tls.X509KeyPair(ac, ak)
	if err != nil {
		t.Fatal(err)
	}
	impostor := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: peerCA.pool, ServerName: serverNames["node-a"], Certificates: []tls.Certificate{pair},
	}}}
	resp, err := impostor.Post(a.srv.URL+"/v1/peer/remote-devices/dev1/attach", "application/json", strings.NewReader(`{"origin_node_id":"node-b"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("agents-CA cert with a mapped SAN must be refused, got %d", resp.StatusCode)
	}

	// A directory refresh of the legacy pool never alters the device-peer pool.
	a.fwd.SetPool(transport.NewEndpointPool(map[string][]string{"node-b": {"http://127.0.0.1:1"}, "node-z": {"http://127.0.0.1:2"}}))
	if code := call(a, "node-b", http.MethodPost, "/v1/peer/remote-devices/query", ""); code != http.StatusOK {
		t.Fatalf("A -> B query after legacy pool refresh: %d", code)
	}
	if got := (remoteDevicePeerView{a.fwd}).Peers(); len(got) != 1 || got[0] != "node-b" {
		t.Fatalf("remote-device peers after legacy pool refresh: %v", got)
	}
}
