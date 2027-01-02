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
	"slices"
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

	callersMu sync.Mutex
	callers   []*nexusv1.PeerCallerIdentity // callers relayed to resolve-vm and bridge create
	// intercept, when set, sees every request first; returning true means
	// it answered the request itself.
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

func (n *testNode) setIntercept(f func(w http.ResponseWriter, r *http.Request) bool) {
	n.callersMu.Lock()
	n.intercept = f
	n.callersMu.Unlock()
}

// relayedCallers are the callers n received on resolve-vm and bridge create.
func (n *testNode) relayedCallers() []*nexusv1.PeerCallerIdentity {
	n.callersMu.Lock()
	defer n.callersMu.Unlock()
	return slices.Clone(n.callers)
}

func newTestCluster(t *testing.T, ids ...string) map[string]*testNode {
	t.Helper()
	return newTestClusterWith(t, clusterOpts{}, ids...)
}

// clusterOpts configures every node of a test cluster.
type clusterOpts struct {
	authz  domain.RemoteDeviceAuthzChecker
	policy *auth.PolicyEngine
	shares domain.RemoteDeviceShareNotifier
}

func newTestClusterWith(t *testing.T, o clusterOpts, ids ...string) map[string]*testNode {
	t.Helper()
	urls := map[string]string{}
	nodes := map[string]*testNode{}
	for _, id := range ids {
		n := &testNode{id: id, vms: &fakeNodeVMs{self: id, vms: map[string]remotedev.BridgeVM{}, deny: map[string]bool{}}}
		n.peers = &pinnedPeers{self: id, urls: urls}
		n.mgr = remotedev.New(remotedev.Options{Authz: o.authz, Shares: o.shares, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ReadyTimeout: 3 * time.Second})
		n.mgr.SetVMResolver(func(ctx context.Context, ref string) (remotedev.VMNetwork, error) {
			return remotedev.VMNetwork{}, domain.ErrNotFound
		})
		client := &httpapi.PeerBridgeHostClient{Peers: n.peers, Streams: n.peers}
		host, err := remotedev.NewBridgeHost(remotedev.BridgeHostOptions{
			LiveVM:  func(ctx context.Context, id string) (remotedev.BridgeVM, error) { return n.vms.ResolveLive(ctx, id) },
			Confirm: client.Confirm, OpenStream: client.OpenStream, NotifyEnded: client.NotifyEnded,
			Firewall: noopRemoteDeviceFirewall{},
			Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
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
		var policy func(context.Context) (domain.Principal, domain.AppPolicy)
		if o.policy != nil {
			policy = func(ctx context.Context) (domain.Principal, domain.AppPolicy) {
				p, _ := auth.PrincipalFromContext(ctx)
				return p, auth.AsAppPolicy(o.policy)
			}
		}
		httpapi.RegisterClusterRemoteDeviceRoutesWithBridges(mux, n.mgr, policy, n.peers, host, n.vms)
		n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.callersMu.Lock()
			intercept := n.intercept
			n.callersMu.Unlock()
			if intercept != nil && intercept(w, r) {
				return
			}
			if r.Method == http.MethodPost && (r.URL.Path == "/v1/peer/remote-devices/resolve-vm" || r.URL.Path == "/v1/peer/remote-devices/bridges") {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				var m nexusv1.CreateRemoteDevicePeerBridgeRequest // caller field shared with resolve-vm
				var rv nexusv1.ResolveRemoteDevicePeerVmRequest
				c := (*nexusv1.PeerCallerIdentity)(nil)
				if r.URL.Path == "/v1/peer/remote-devices/bridges" && wire.Unmarshal(b, &m) == nil {
					c = m.GetCaller()
				} else if wire.Unmarshal(b, &rv) == nil {
					c = rv.GetCaller()
				}
				if c != nil {
					n.callersMu.Lock()
					n.callers = append(n.callers, c)
					n.callersMu.Unlock()
				}
			}
			if peer := r.Header.Get(hdrTestPeer); peer != "" {
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: peer}))
			} else if sub := r.Header.Get("X-Test-Subject"); sub != "" {
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: sub, AuthMethod: r.Header.Get("X-Test-Auth-Method")}))
			} else {
				// Authentication is on: public callers are OIDC users.
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: "oidc:carol", AuthMethod: "oidc"}))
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
	// B sees the original caller: origin C, while its transport peer is A.
	relayed := b.relayedCallers()
	if len(relayed) == 0 {
		t.Fatal("B received no relayed caller")
	}
	for _, rc := range relayed {
		if rc.GetOriginNodeId() != "c" || rc.GetSubject() != "oidc:carol" || rc.GetAuthMethod() != "oidc" {
			t.Fatalf("B got caller %v, want origin c / oidc:carol", rc)
		}
	}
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
		{"c", b.srv.URL, http.MethodPatch, "/v1/peer/remote-devices/bridges/" + leaseID, &nexusv1.UpdateRemoteDevicePeerBridgeRequest{LeaseGeneration: spec.Generation, VmId: "vm-b", VmInstanceId: "inst-1", Caller: &nexusv1.PeerCallerIdentity{Subject: "x", AuthMethod: "oidc"}}},
		{"c", b.srv.URL, http.MethodDelete, "/v1/peer/remote-devices/bridges/" + leaseID, &nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: spec.Generation, VmId: "vm-b", VmInstanceId: "inst-1"}},
		{"c", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/" + leaseID + "/confirm", &nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", VmNodeId: "b", BridgeToken: spec.BridgeToken}},
		{"c", a.srv.URL, http.MethodDelete, "/v1/peer/remote-devices/leases/" + leaseID, &nexusv1.NotifyRemoteDevicePeerLeaseEndedRequest{LeaseGeneration: spec.Generation, VmId: "vm-b", VmInstanceId: "inst-1", BridgeToken: spec.BridgeToken}},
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
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", VmNodeId: "b", BridgeToken: "bad"}); code != http.StatusForbidden || !bytes.Contains(body, []byte("INVALID_TOKEN")) {
		t.Fatalf("bad token confirm: %d %s", code, body)
	}
	code, body := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/"+leaseID+"/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: spec.Generation + 9, DeviceId: id, VmId: "vm-b", VmInstanceId: "inst-1", VmNodeId: "b", BridgeToken: spec.BridgeToken})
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
	b.vms.deny["oidc:carol"] = true
	b.vms.mu.Unlock()
	if code, _ := doJSON(t, http.MethodPatch, c.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 900}); code == http.StatusOK {
		t.Fatal("extension allowed after the caller lost VM access")
	}
	b.vms.mu.Lock()
	delete(b.vms.deny, "oidc:carol")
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
		Caller: &nexusv1.PeerCallerIdentity{Subject: "oidc:carol", AuthMethod: "oidc", OriginNodeId: "c"}})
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

func TestPeerBridgeRoutesRequireFencingFields(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	b := nodes["b"]
	vm := remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "bob"}
	b.vms.vms["vm-b"] = vm
	b.vms.vms["name-b"] = vm // resolvable by name, but not canonical
	carol := &nexusv1.PeerCallerIdentity{Subject: "oidc:carol", AuthMethod: "oidc", OriginNodeId: "c"}
	full := func() *nexusv1.CreateRemoteDevicePeerBridgeRequest {
		return &nexusv1.CreateRemoteDevicePeerBridgeRequest{LeaseId: "rdl_x", LeaseGeneration: 1, DeviceId: "rdev_x", VmId: "vm-b", VmInstanceId: "inst-1",
			DeviceNodeId: "a", BridgeToken: "tok", Caller: carol}
	}
	for name, mut := range map[string]func(*nexusv1.CreateRemoteDevicePeerBridgeRequest){
		"device_node_id": func(r *nexusv1.CreateRemoteDevicePeerBridgeRequest) { r.DeviceNodeId = "" },
		"vm_instance_id": func(r *nexusv1.CreateRemoteDevicePeerBridgeRequest) { r.VmInstanceId = "" },
		"generation":     func(r *nexusv1.CreateRemoteDevicePeerBridgeRequest) { r.LeaseGeneration = 0 },
		"vm name":        func(r *nexusv1.CreateRemoteDevicePeerBridgeRequest) { r.VmId = "name-b" },
	} {
		req := full()
		mut(req)
		code, body := peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", req)
		if code != http.StatusBadRequest || !bytes.Contains(body, []byte("VALIDATION")) {
			t.Errorf("create without %s: %d %s", name, code, body)
		}
	}
	for _, tc := range []struct {
		method string
		msg    wireMsg
	}{
		{http.MethodPatch, &nexusv1.UpdateRemoteDevicePeerBridgeRequest{LeaseGeneration: 1, VmId: "vm-b", Caller: carol}},
		{http.MethodPatch, &nexusv1.UpdateRemoteDevicePeerBridgeRequest{VmId: "vm-b", VmInstanceId: "inst-1", Caller: carol}},
		{http.MethodDelete, &nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: 1, VmInstanceId: "inst-1"}},
		{http.MethodDelete, &nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: 1, VmId: "vm-b"}},
	} {
		code, body := peerCall(t, "a", b.srv.URL, tc.method, "/v1/peer/remote-devices/bridges/rdl_x", tc.msg)
		if code != http.StatusBadRequest || !bytes.Contains(body, []byte("VALIDATION")) {
			t.Errorf("%s %v: %d %s", tc.method, tc.msg, code, body)
		}
	}
	a := nodes["a"]
	code, body := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/rdl_x/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: 1, DeviceId: "rdev_x", VmId: "vm-b", VmInstanceId: "inst-1", BridgeToken: "tok"})
	if code != http.StatusBadRequest || !bytes.Contains(body, []byte("vm_node_id")) {
		t.Errorf("confirm without vm_node_id: %d %s", code, body)
	}
}

// Every bridge, confirm and lease-ended route refuses a body that sets both
// the legacy vm_id/vm_instance_id and a typed target, even when they name the
// same VM run.
func TestPeerRoutesRejectMixedLegacyAndTypedTarget(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "bob"}
	carol := &nexusv1.PeerCallerIdentity{Subject: "oidc:carol", AuthMethod: "oidc", OriginNodeId: "b"}
	same := &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Vm{Vm: &nexusv1.PeerAttachVMTarget{VmId: "vm-b", VmInstanceId: "inst-1"}}}
	for _, tc := range []struct {
		name, node, from, method, path string
		msg                            wireMsg
	}{
		{"create", "b", "a", http.MethodPost, "/v1/peer/remote-devices/bridges", &nexusv1.CreateRemoteDevicePeerBridgeRequest{LeaseId: "rdl_x", LeaseGeneration: 1,
			DeviceId: "rdev_x", VmId: "vm-b", VmInstanceId: "inst-1", DeviceNodeId: "a", BridgeToken: "tok", Caller: carol, Target: same}},
		{"update", "b", "a", http.MethodPatch, "/v1/peer/remote-devices/bridges/rdl_x", &nexusv1.UpdateRemoteDevicePeerBridgeRequest{LeaseGeneration: 1,
			VmId: "vm-b", VmInstanceId: "inst-1", Caller: carol, Target: same}},
		{"delete", "b", "a", http.MethodDelete, "/v1/peer/remote-devices/bridges/rdl_x", &nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: 1,
			VmId: "vm-b", Target: same}},
		{"confirm", "a", "b", http.MethodPost, "/v1/peer/remote-devices/leases/rdl_x/confirm", &nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: 1,
			DeviceId: "rdev_x", VmNodeId: "b", VmInstanceId: "inst-1", BridgeToken: "tok", Target: same}},
		{"ended", "a", "b", http.MethodDelete, "/v1/peer/remote-devices/leases/rdl_x", &nexusv1.NotifyRemoteDevicePeerLeaseEndedRequest{LeaseGeneration: 1,
			VmId: "vm-b", VmInstanceId: "inst-1", BridgeToken: "tok", Target: same}},
	} {
		url := a.srv.URL
		if tc.node == "b" {
			url = b.srv.URL
		}
		code, body := peerCall(t, tc.from, url, tc.method, tc.path, tc.msg)
		if code != http.StatusBadRequest || !bytes.Contains(body, []byte("VALIDATION")) {
			t.Errorf("%s with mixed target: %d %s", tc.name, code, body)
		}
	}

	// A typed VM target alone is read: an unknown run is VM_NOT_FOUND, not
	// a validation error.
	code, body := peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", &nexusv1.CreateRemoteDevicePeerBridgeRequest{LeaseId: "rdl_y",
		LeaseGeneration: 1, DeviceId: "rdev_x", DeviceNodeId: "a", BridgeToken: "tok", Caller: carol,
		Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Vm{Vm: &nexusv1.PeerAttachVMTarget{VmId: "vm-gone", VmInstanceId: "inst-1"}}}})
	if code == http.StatusBadRequest || !bytes.Contains(body, []byte("VM_NOT_FOUND")) {
		t.Errorf("typed vm target for an unknown vm: %d %s", code, body)
	}

	// A job attempt target this node has not prepared (no per-attempt
	// network namespace) fails closed, before any bridge exists.
	code, body = peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", &nexusv1.CreateRemoteDevicePeerBridgeRequest{LeaseId: "rdl_job",
		LeaseGeneration: 1, DeviceId: "rdev_x", DeviceNodeId: "a", BridgeToken: "tok", Caller: carol,
		Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{Job: &nexusv1.PeerAttachJobTarget{JobId: "job-1", AttemptId: "att-1"}}}})
	if code != http.StatusNotFound || !bytes.Contains(body, []byte("VM_NOT_FOUND")) {
		t.Errorf("job target create: %d %s", code, body)
	}
	if _, _, ok := b.host.Get("rdl_job"); ok {
		t.Error("refused job target left a bridge")
	}
	// A typed job target without its attempt is refused.
	code, body = peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/leases/rdl_x/confirm", &nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: 1,
		DeviceId: "rdev_x", VmNodeId: "b", BridgeToken: "tok",
		Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{Job: &nexusv1.PeerAttachJobTarget{JobId: "job-1"}}}})
	if code != http.StatusBadRequest || !bytes.Contains(body, []byte("VALIDATION")) {
		t.Errorf("job target without attempt_id: %d %s", code, body)
	}
}
