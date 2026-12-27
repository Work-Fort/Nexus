// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// hdrTestPeer names the authenticated cluster peer (mTLS node ID) of a request.
const hdrTestPeer = "X-Test-Peer"

// pinnedPeers reaches the other test nodes as self, authenticated by node ID.
type pinnedPeers struct {
	self string
	mu   sync.Mutex
	urls map[string]string
}

func (p *pinnedPeers) SelfID() string { return p.self }
func (p *pinnedPeers) Peers() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for k := range p.urls {
		if k != p.self {
			out = append(out, k)
		}
	}
	return out
}
func (p *pinnedPeers) url(peer string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.urls[peer]
}
func (p *pinnedPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	req, _ := http.NewRequestWithContext(ctx, method, p.url(peer)+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hdrTestPeer, p.self)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return b, resp.StatusCode, err
}
func (p *pinnedPeers) DialPeerWebSocket(ctx context.Context, peer, path string) (*websocket.Conn, error) {
	h := http.Header{}
	h.Set(hdrTestPeer, p.self)
	ws, _, err := websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(p.url(peer), "http")+path, h)
	return ws, err
}

type fakeNodeVMs struct {
	self string
	mu   sync.Mutex
	vms  map[string]remotedev.BridgeVM
	deny map[string]bool // caller subjects without VM access
}

func (f *fakeNodeVMs) SelfID() string { return f.self }
func (f *fakeNodeVMs) ResolveLive(_ context.Context, ref string) (remotedev.BridgeVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[ref]
	if !ok {
		return remotedev.BridgeVM{}, remotedev.ErrBridgeVMNotFound
	}
	return vm, nil
}
func (f *fakeNodeVMs) MayUse(_ context.Context, caller auth.Principal, _ remotedev.BridgeVM) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.deny[caller.Subject]
}

type testNode struct {
	id    string
	mgr   *remotedev.Manager
	host  *remotedev.BridgeHost
	vms   *fakeNodeVMs
	peers *pinnedPeers
	srv   *httptest.Server
}

func newTestCluster(t *testing.T, ids ...string) map[string]*testNode {
	t.Helper()
	urls := map[string]string{}
	nodes := map[string]*testNode{}
	for _, id := range ids {
		n := &testNode{id: id, vms: &fakeNodeVMs{self: id, vms: map[string]remotedev.BridgeVM{}, deny: map[string]bool{}}}
		n.peers = &pinnedPeers{self: id, urls: urls}
		n.mgr = remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ReadyTimeout: 3 * time.Second})
		n.mgr.SetVMResolver(func(ctx context.Context, ref string) (remotedev.VMNetwork, error) {
			return remotedev.VMNetwork{}, domain.ErrNotFound
		})
		client := &httpapi.PeerBridgeHostClient{Peers: n.peers, Streams: n.peers}
		host, err := remotedev.NewBridgeHost(remotedev.BridgeHostOptions{
			LiveVM:  func(ctx context.Context, id string) (remotedev.BridgeVM, error) { return n.vms.ResolveLive(ctx, id) },
			Confirm: client.Confirm, OpenStream: client.OpenStream, NotifyEnded: client.NotifyEnded,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		n.host = host
		bridge := &httpapi.PeerRemoteBridge{Peers: n.peers, Caller: func(ctx context.Context) *nexusv1.PeerCallerIdentity {
			return httpapi.PublicCallerIdentity(ctx, n.peers)
		}}
		n.mgr.SetRemoteBridge(bridge)
		n.mgr.SetRemoteVMResolver(bridge.ResolveVM)
		n.mgr.SetVMReleaseHook(host.ReleaseVM)
		mux := http.NewServeMux()
		httpapi.RegisterClusterRemoteDeviceRoutesWithBridges(mux, n.mgr, nil, n.peers, host, n.vms)
		n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if peer := r.Header.Get(hdrTestPeer); peer != "" {
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: "node:" + peer, AuthMethod: "mtls", PeerID: peer, Groups: []string{"cluster:peers"}}))
			} else if sub := r.Header.Get("X-Test-Subject"); sub != "" {
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: sub, AuthMethod: r.Header.Get("X-Test-Auth-Method")}))
			}
			mux.ServeHTTP(w, r)
		}))
		urls[id] = n.srv.URL
		nodes[id] = n
		t.Cleanup(func() {
			host.Close()
			n.mgr.Close()
			n.srv.Close()
		})
	}
	return nodes
}

// connectDevice registers one adb device on n's tunnel and returns the
// tunnel and the device ID.
func connectDevice(t *testing.T, n *testNode, serial string) (*websocket.Conn, string) {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(n.srv.URL, "http")+"/v1/remote-devices/connect?owner=alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	if err := ws.WriteJSON(map[string]any{"type": "register", "devices": []map[string]string{{"kind": "adb", "serial": serial, "label": "Pixel"}}}); err != nil {
		t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var m map[string]any
		if err := ws.ReadJSON(&m); err != nil {
			t.Fatal(err)
		}
		if m["type"] == "registered" {
			_ = ws.SetReadDeadline(time.Time{})
			return ws, m["devices"].([]any)[0].(map[string]any)["id"].(string)
		}
	}
}

func peerCall(t *testing.T, from, url, method, path string, m proto.Message) (int, []byte) {
	t.Helper()
	b, _ := wire.Marshal(m)
	req, _ := http.NewRequest(method, url+path, bytes.NewReader(b))
	if from != "" {
		req.Header.Set(hdrTestPeer, from)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

type wireMsg = proto.Message

func TestRemoteDeviceThreeNodeLeaseAcrossNodes(t *testing.T) {
	nodes := newTestCluster(t, "a", "b", "c")
	a, b, c := nodes["a"], nodes["b"], nodes["c"]
	b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "bob"}
	tun, id := connectDevice(t, a, "SER1")

	// list through C
	code, list := doJSON(t, http.MethodGet, c.srv.URL+"/v1/remote-devices", nil)
	if code != http.StatusOK || len(list["devices"].([]any)) != 1 {
		t.Fatalf("list on C: %d %v", code, list)
	}
	// lease through C: device on A, VM on B
	code, l := doJSON(t, http.MethodPost, c.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "vm-b", "ttl_sec": 60})
	if code != http.StatusOK {
		t.Fatalf("lease via C: %d %v", code, l)
	}
	leaseID := l["lease_id"].(string)
	spec, _, ok := b.host.Get(leaseID)
	if !ok || spec.DeviceNodeID != "a" || spec.VMInstanceID != "inst-1" {
		t.Fatalf("bridge on B: %+v %v", spec, ok)
	}
	bind, pending, ok := a.mgr.RemoteBindOf(leaseID)
	if !ok || pending || bind.VMNodeID != "b" {
		t.Fatalf("binding on A: %+v pending=%v %v", bind, pending, ok)
	}
	endpoint := l["endpoint"].(string)

	// bytes flow VM (B) <-> device (A)
	conn, err := net.DialTimeout("tcp", endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = tun.SetReadDeadline(time.Now().Add(5 * time.Second))
	var open map[string]any
	for open == nil || open["type"] != "stream_open" {
		if err := tun.ReadJSON(&open); err != nil {
			t.Fatal(err)
		}
	}
	sid := uint32(open["stream_id"].(float64))
	_ = tun.WriteJSON(map[string]any{"type": "stream_ready", "stream_id": sid})
	if _, err := conn.Write([]byte("host:version")); err != nil {
		t.Fatal(err)
	}
	for {
		typ, data, err := tun.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if typ == websocket.BinaryMessage {
			if binary.BigEndian.Uint32(data) != sid || string(data[4:]) != "host:version" {
				t.Fatalf("device got %q", data)
			}
			break
		}
	}
	frame := make([]byte, 4+4)
	binary.BigEndian.PutUint32(frame, sid)
	copy(frame[4:], "OKAY")
	_ = tun.WriteMessage(websocket.BinaryMessage, frame)
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OKAY" {
		t.Fatalf("vm got %q %v", buf, err)
	}

	// wrong peers are refused on the pinned routes
	for _, tc := range []struct {
		from, url, method, path string
		msg                     wireMsg
	}{
		{"c", b.srv.URL, http.MethodPatch, "/v1/peer/remote-devices/bridges/" + leaseID, &nexusv1.UpdateRemoteDevicePeerBridgeRequest{LeaseGeneration: spec.Generation, Caller: &nexusv1.PeerCallerIdentity{Subject: "x", AuthMethod: "oidc"}}},
		{"c", b.srv.URL, http.MethodDelete, "/v1/peer/remote-devices/bridges/" + leaseID, &nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: spec.Generation}},
		{"c", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/" + leaseID + "/confirm", &nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation, BridgeToken: spec.BridgeToken}},
		{"c", a.srv.URL, http.MethodDelete, "/v1/peer/remote-devices/leases/" + leaseID, &nexusv1.NotifyRemoteDevicePeerLeaseEndedRequest{LeaseGeneration: spec.Generation, BridgeToken: spec.BridgeToken}},
	} {
		code, body := peerCall(t, tc.from, tc.url, tc.method, tc.path, tc.msg)
		if code != http.StatusForbidden || !bytes.Contains(body, []byte("UNAUTHORIZED_PEER")) {
			t.Fatalf("%s %s from %s: %d %s", tc.method, tc.path, tc.from, code, body)
		}
	}
	// a non-peer caller is refused on every peer route
	req, _ := http.NewRequest(http.MethodPost, b.srv.URL+"/v1/peer/remote-devices/resolve-vm", strings.NewReader("{}"))
	req.Header.Set("X-Test-Subject", "user")
	req.Header.Set("X-Test-Auth-Method", "oidc")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("oidc user on resolve-vm: %d", resp.StatusCode)
	}
	// a pinned confirm with a bad token is 403 INVALID_TOKEN; a negative
	// decision is 200 active:false
	if code, body := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/"+leaseID+"/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", BridgeToken: "bad"}); code != http.StatusForbidden || !bytes.Contains(body, []byte("INVALID_TOKEN")) {
		t.Fatalf("bad token confirm: %d %s", code, body)
	}
	code, body := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/"+leaseID+"/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation + 9, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", BridgeToken: spec.BridgeToken})
	var cr nexusv1.ConfirmRemoteDevicePeerLeaseResponse
	if code != http.StatusOK || wire.Unmarshal(body, &cr) != nil || cr.GetActive() || cr.GetError().GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION {
		t.Fatalf("negative confirm: %d %s", code, body)
	}

	// extend through C moves B's expiry; a caller who lost VM access cannot
	if code, body := doJSON(t, http.MethodPatch, c.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 600}); code != http.StatusOK {
		t.Fatalf("extend via C: %d %v", code, body)
	}
	if s, _, _ := b.host.Get(leaseID); time.Until(s.ExpiresAt) < 5*time.Minute {
		t.Fatalf("B expiry not extended: %v", s.ExpiresAt)
	}
	b.vms.mu.Lock()
	b.vms.deny["node:c"] = true
	b.vms.mu.Unlock()
	if code, _ := doJSON(t, http.MethodPatch, c.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 900}); code == http.StatusOK {
		t.Fatal("extension allowed after the caller lost VM access")
	}
	b.vms.mu.Lock()
	delete(b.vms.deny, "node:c")
	b.vms.mu.Unlock()

	// end through C tears down B
	if code, body := doJSON(t, http.MethodDelete, c.srv.URL+"/v1/remote-devices/"+id+"/lease", nil); code != http.StatusNoContent {
		t.Fatalf("unlease via C: %d %v", code, body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, ok := b.host.Get(leaseID); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("B bridge not torn down after unlease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// replaying the create for the torn-down generation never binds
	code, body = peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", &nexusv1.CreateRemoteDevicePeerBridgeRequest{
		LeaseId: leaseID, LeaseGeneration: spec.Generation, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", DeviceNodeId: "a", BridgeToken: spec.BridgeToken,
		Caller: &nexusv1.PeerCallerIdentity{Subject: "node:c", AuthMethod: "node"}})
	if code != http.StatusConflict || !bytes.Contains(body, []byte("STALE_GENERATION")) {
		t.Fatalf("replayed create: %d %s", code, body)
	}
}

func TestRemoteDeviceVMNotFoundAnywhere(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	_, id := connectDevice(t, nodes["a"], "SER2")
	code, body := doJSON(t, http.MethodPost, nodes["a"].srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "ghost", "ttl_sec": 60})
	if code != http.StatusNotFound || !strings.Contains(body["detail"].(string), "vm ghost not found") {
		t.Fatalf("missing vm: %d %v", code, body)
	}
}
