// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// routedPeers reaches each peer through its own handler, authenticated as a
// cluster peer named self. Peers missing from handlers are unreachable.
type routedPeers struct {
	self     string
	ids      []string
	handlers map[string]http.Handler
	owners   map[string][2]string // vm ref -> canonical ID, owner node

	mu    sync.Mutex
	calls []string // "peer path vm_ref"
}

func (p *routedPeers) SelfID() string  { return p.self }
func (p *routedPeers) Peers() []string { return slices.Clone(p.ids) }
func (p *routedPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	ref := ""
	if path == "/v1/peer/remote-devices/resolve-vm" {
		var req nexusv1.ResolveRemoteDevicePeerVmRequest
		_ = wire.Unmarshal(body, &req)
		ref = req.GetVmRef()
	}
	p.mu.Lock()
	p.calls = append(p.calls, peer+" "+path+" "+ref)
	p.mu.Unlock()
	h, ok := p.handlers[peer]
	if !ok {
		return nil, 0, errors.New("dial timeout")
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(body)).WithContext(ctx)
	r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: "node:" + p.self, AuthMethod: "mtls", PeerID: p.self, Groups: []string{"cluster:peers"}}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Body.Bytes(), w.Code, nil
}

func (p *routedPeers) callsTo(peer string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, c := range p.calls {
		if strings.HasPrefix(c, peer+" ") {
			out = append(out, c)
		}
	}
	return out
}

// ownerPeers adds the replicated VM placement to routedPeers.
type ownerPeers struct{ *routedPeers }

func (p ownerPeers) ResolveVMOwner(ref string) (string, string, bool) {
	o, ok := p.owners[ref]
	return o[0], o[1], ok
}

// queryAnswer serves a fixed peer query answer.
func queryAnswer(resp *nexusv1.QueryLocalRemoteDevicesResponse) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/peer/remote-devices/query" {
			http.NotFound(w, r)
			return
		}
		writeProto(w, http.StatusOK, resp)
	})
}

// vmHost answers resolve-vm for the VM IDs it runs, VM_NOT_FOUND otherwise.
func vmHost(self string, vms map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.ResolveRemoteDevicePeerVmRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		for id, name := range vms {
			if req.GetVmRef() == id || req.GetVmRef() == name {
				writeProto(w, http.StatusOK, &nexusv1.ResolveRemoteDevicePeerVmResponse{VmId: id, VmInstanceId: "inst-" + id, VmOwner: "u1", VmNodeId: self})
				return
			}
		}
		writePeerError(w, rdpVMNotFound, "vm not found")
	})
}

func brokerMux(self string) *http.ServeMux {
	mux := http.NewServeMux()
	RegisterBrokerRemoteDevicePeerRoutes(mux, func() string { return self })
	return mux
}

func TestResolveOwnerPermanentMatchPlusUnreachableEphemeralIsUnavailable(t *testing.T) {
	peers := &routedPeers{self: "c", ids: []string{"a", "laptop"}, handlers: map[string]http.Handler{
		"a": queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}}),
	}}
	if _, code, err := ResolveRemoteDeviceOwner(context.Background(), emptyMgr(), peers, caller, "d1"); err == nil || RemoteDevicePeerStatus(code) != http.StatusServiceUnavailable {
		t.Fatalf("got %v %v, want 503 UNAVAILABLE", code, err)
	}
}

func TestResolveOwnerTwoClaimantsBeatUnreachablePeer(t *testing.T) {
	peers := &routedPeers{self: "c", ids: []string{"a", "b", "x"}, handlers: map[string]http.Handler{
		"a": queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}}),
		"b": queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "b", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "b")}}),
	}}
	if _, code, err := ResolveRemoteDeviceOwner(context.Background(), emptyMgr(), peers, caller, "d1"); err == nil || RemoteDevicePeerStatus(code) != http.StatusConflict {
		t.Fatalf("got %v %v, want 409 AMBIGUOUS_DEVICE", code, err)
	}
}

func TestResolveOwnerGenericRoute404FailsClosed(t *testing.T) {
	peers := &routedPeers{self: "c", ids: []string{"a", "old"}, handlers: map[string]http.Handler{
		"a":   queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}}),
		"old": http.NotFoundHandler(),
	}}
	if _, code, err := ResolveRemoteDeviceOwner(context.Background(), emptyMgr(), peers, caller, "d1"); err == nil || RemoteDevicePeerStatus(code) != http.StatusServiceUnavailable {
		t.Fatalf("got %v %v, want 503: a route 404 is never an empty answer", code, err)
	}
}

func TestSelfInPeersNeverDuplicatesOrConflicts(t *testing.T) {
	// An implementation that lists itself: asking self would claim d1 twice.
	self := queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "c", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d9", "c")}})
	peers := &routedPeers{self: "c", ids: []string{"c", "a", ""}, handlers: map[string]http.Handler{
		"c": self,
		"a": queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}}),
	}}
	o, _, err := ResolveRemoteDeviceOwner(context.Background(), emptyMgr(), peers, caller, "d1")
	if err != nil || o.NodeID != "a" {
		t.Fatalf("got %+v %v, want owner a", o, err)
	}
	if got := peers.callsTo("c"); len(got) != 0 {
		t.Fatalf("self was queried: %v", got)
	}
	list := listClusterRemoteDevices(context.Background(), emptyMgr(), peers, caller)
	if len(list.GetDevices()) != 1 || list.GetDevices()[0].GetId() != "d1" {
		t.Fatalf("list = %v, want only d1 once", list.GetDevices())
	}
}

func TestBrokerPeerRoutes(t *testing.T) {
	mux := brokerMux("broker")
	peerP := auth.Principal{Subject: "node:c", AuthMethod: "mtls", PeerID: "c", Groups: []string{"cluster:peers"}}
	do := func(path string, p *auth.Principal, m proto.Message) *httptest.ResponseRecorder {
		b, _ := wire.Marshal(m)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		if p != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), *p))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	query := &nexusv1.QueryLocalRemoteDevicesRequest{Caller: caller}
	resolve := &nexusv1.ResolveRemoteDevicePeerVmRequest{Caller: caller, VmRef: "vm1", DeviceNodeId: "c"}
	for name, p := range map[string]auth.Principal{
		"oidc":     {Subject: "u1", AuthMethod: "oidc"},
		"loopback": {Subject: "local", AuthMethod: "loopback"},
	} {
		for _, tc := range []struct {
			path string
			m    proto.Message
		}{{"/v1/peer/remote-devices/query", query}, {"/v1/peer/remote-devices/resolve-vm", resolve}} {
			if w := do(tc.path, &p, tc.m); w.Code != http.StatusForbidden {
				t.Errorf("%s %s: got %d %s, want 403", name, tc.path, w.Code, w.Body)
			}
		}
	}
	badOrigin := &nexusv1.QueryLocalRemoteDevicesRequest{Caller: &nexusv1.PeerCallerIdentity{Subject: "oidc:u1", AuthMethod: "oidc", OriginNodeId: "b"}}
	if w := do("/v1/peer/remote-devices/query", &peerP, badOrigin); w.Code != http.StatusForbidden {
		t.Errorf("bad origin: got %d %s, want 403", w.Code, w.Body)
	}
	scoped := &nexusv1.QueryLocalRemoteDevicesRequest{Caller: &nexusv1.PeerCallerIdentity{Subject: "k", AuthMethod: "api_key", OriginNodeId: "c", CredentialScopes: []string{"vm:read"}}}
	if w := do("/v1/peer/remote-devices/query", &peerP, scoped); w.Code != http.StatusForbidden {
		t.Errorf("scoped caller: got %d %s, want 403", w.Code, w.Body)
	}
	if w := do("/v1/peer/remote-devices/resolve-vm", &peerP, &nexusv1.ResolveRemoteDevicePeerVmRequest{Caller: caller, VmRef: "vm1", DeviceNodeId: "b"}); w.Code != http.StatusForbidden {
		t.Errorf("device node not transport: got %d %s, want 403", w.Code, w.Body)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/peer/remote-devices/query", strings.NewReader("{not json"))
	r = r.WithContext(auth.WithPrincipal(r.Context(), peerP))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad body: got %d, want 400", w.Code)
	}

	w = do("/v1/peer/remote-devices/query", &peerP, query)
	var qr nexusv1.QueryLocalRemoteDevicesResponse
	if w.Code != http.StatusOK || wire.Unmarshal(w.Body.Bytes(), &qr) != nil || qr.GetNodeId() != "broker" || len(qr.GetDevices()) != 0 {
		t.Fatalf("query: got %d %s, want 200 empty from broker", w.Code, w.Body)
	}
	w = do("/v1/peer/remote-devices/resolve-vm", &peerP, resolve)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "VM_NOT_FOUND") {
		t.Fatalf("resolve-vm: got %d %s, want 404 VM_NOT_FOUND", w.Code, w.Body)
	}
	if w := do("/v1/remote-devices/connect", &peerP, query); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("broker serves connect: %d", w.Code)
	}

	// A cluster with a broker-only peer resolves the device and the VM.
	peers := &routedPeers{self: "c", ids: []string{"a", "broker"}, handlers: map[string]http.Handler{
		"a":      queryAnswer(&nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}}),
		"broker": mux,
	}}
	if o, _, err := ResolveRemoteDeviceOwner(context.Background(), emptyMgr(), peers, caller, "d1"); err != nil || o.NodeID != "a" {
		t.Fatalf("lease lookup with broker peer: got %+v %v", o, err)
	}
	peers.handlers["a"] = vmHost("a", map[string]string{"vm-1": "builder"})
	b := &PeerRemoteBridge{Peers: peers, Caller: func(context.Context) *nexusv1.PeerCallerIdentity { return caller }}
	if tgt, err := b.ResolveVM(context.Background(), "builder"); err != nil || tgt.NodeID != "a" {
		t.Fatalf("resolve vm with broker peer: got %+v %v", tgt, err)
	}
}

func TestResolveVMUsesRecordedOwnerOnly(t *testing.T) {
	newPeers := func() *routedPeers {
		return &routedPeers{self: "c", ids: []string{"a", "b"},
			handlers: map[string]http.Handler{
				"a": vmHost("a", map[string]string{"vm-1": "builder"}),
				// b runs another VM of the same name.
				"b": vmHost("b", map[string]string{"vm-other": "builder"}),
			},
			owners: map[string][2]string{"builder": {"vm-1", "a"}, "vm-1": {"vm-1", "a"}, "mine": {"vm-self", "c"}},
		}
	}
	callerFn := func(context.Context) *nexusv1.PeerCallerIdentity { return caller }

	p := newPeers()
	b := &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	tgt, err := b.ResolveVM(context.Background(), "builder")
	if err != nil || tgt.NodeID != "a" || tgt.VMID != "vm-1" || tgt.InstanceID != "inst-vm-1" {
		t.Fatalf("got %+v %v, want vm-1 on a", tgt, err)
	}
	if got := p.callsTo("a"); len(got) != 1 || !strings.HasSuffix(got[0], " vm-1") {
		t.Fatalf("owner calls = %v, want one with the canonical ID", got)
	}
	if got := p.callsTo("b"); len(got) != 0 {
		t.Fatalf("other peer asked: %v", got)
	}

	// The recorded host lost the VM: not found, never rebound on b.
	p = newPeers()
	p.handlers["a"] = vmHost("a", nil)
	b = &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	if _, err := b.ResolveVM(context.Background(), "builder"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing on owner: got %v, want not found", err)
	}
	if got := p.callsTo("b"); len(got) != 0 {
		t.Fatalf("fell back to b: %v", got)
	}

	// The recorded host is unreachable: unavailable, never rebound on b.
	p = newPeers()
	delete(p.handlers, "a")
	b = &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	if _, err := b.ResolveVM(context.Background(), "builder"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("owner unreachable: got %v, want unavailable", err)
	}
	if got := p.callsTo("b"); len(got) != 0 {
		t.Fatalf("fell back to b: %v", got)
	}

	// The recorded host refuses the caller: forbidden.
	p = newPeers()
	p.handlers["a"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writePeerError(w, rdpForbidden, "no") })
	b = &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	if _, err := b.ResolveVM(context.Background(), "builder"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("owner refuses: got %v, want forbidden", err)
	}

	// Recorded on this node: not found without asking anyone.
	p = newPeers()
	b = &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	if _, err := b.ResolveVM(context.Background(), "mine"); !errors.Is(err, domain.ErrNotFound) || len(p.calls) != 0 {
		t.Fatalf("self-owned: got %v calls %v", err, p.calls)
	}

	// No record: fan out (b's VM of that name is found by name).
	p = newPeers()
	p.handlers["a"] = vmHost("a", nil)
	b = &PeerRemoteBridge{Peers: ownerPeers{p}, Caller: callerFn}
	if tgt, err := b.ResolveVM(context.Background(), "unrecorded-builder"); !errors.Is(err, domain.ErrNotFound) || tgt != nil {
		t.Fatalf("unrecorded: got %+v %v", tgt, err)
	}
	if len(p.callsTo("a")) != 1 || len(p.callsTo("b")) != 1 {
		t.Fatalf("unrecorded ref did not fan out: %v", p.calls)
	}
}
