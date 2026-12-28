// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

type fakePeers struct {
	self    string
	answers map[string]*nexusv1.QueryLocalRemoteDevicesResponse
	fail    map[string]bool
}

func (f *fakePeers) SelfID() string { return f.self }
func (f *fakePeers) Peers() []string {
	var out []string
	for k := range f.answers {
		out = append(out, k)
	}
	for k := range f.fail {
		out = append(out, k)
	}
	return out
}
func (f *fakePeers) CallPeer(_ context.Context, peer, _, path string, _ []byte) ([]byte, int, error) {
	if path != "/v1/peer/remote-devices/query" {
		return nil, 0, errors.New("unexpected path " + path)
	}
	if f.fail[peer] {
		return nil, 0, errors.New("timeout")
	}
	b, err := wire.Marshal(f.answers[peer])
	return b, http.StatusOK, err
}

func rec(id, node string) *nexusv1.LocalRemoteDeviceRecord {
	return &nexusv1.LocalRemoteDeviceRecord{Device: &nexusv1.RemoteDevice{Id: id}, OwnerNodeId: node, ActiveLeaseId: "secret-lease", ActiveLeaseGeneration: 7}
}

func emptyMgr() *remotedev.Manager {
	return remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
}

var caller = &nexusv1.PeerCallerIdentity{Subject: "oidc:u1", AuthMethod: "oidc", OriginNodeId: "c"}

func TestRemoteDevicePeerStatusMapping(t *testing.T) {
	cases := map[nexusv1.RemoteDevicePeerErrorCode]int{
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION:           400,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER:    403,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN:            403,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_INVALID_TOKEN:        403,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND:     404,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_NOT_FOUND:         404,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_LEASE_NOT_FOUND:      404,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_AMBIGUOUS_DEVICE:     409,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED:       409,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION:     409,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_INSTANCE_MISMATCH: 409,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED:              409,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE:          503,
	}
	for code, want := range cases {
		if got := RemoteDevicePeerStatus(code); got != want {
			t.Errorf("%v: got %d want %d", code, got, want)
		}
	}
}

func TestPeerQueryRejectsNonPeers(t *testing.T) {
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, &fakePeers{self: "a"})
	body, _ := wire.Marshal(&nexusv1.QueryLocalRemoteDevicesRequest{Caller: caller})
	for name, p := range map[string]auth.Principal{
		"oidc":    {Subject: "u1", AuthMethod: "oidc"},
		"agent":   {Subject: "agent:x", AuthMethod: "mtls"},
		"api_key": {Subject: "k", AuthMethod: "api_key"},
		// Legacy peer auth is refused on the peer routes, also with
		// remote_device_peers disabled: no fallback to the peer token or
		// CN-matched cluster:peers node certificates.
		"legacy cluster:peers mtls": {Subject: "c", AuthMethod: "mtls", PeerID: "c", Groups: []string{"cluster:peers"}},
		"peer_token":                {Subject: "peer:10.0.0.3", AuthMethod: "peer_token", Groups: []string{"system:peer"}},
		"loopback":                  {Subject: "loopback", AuthMethod: "loopback", Groups: []string{"system:loopback"}},
		"device peer without node":  {AuthMethod: auth.AuthMethodDevicePeer},
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/peer/remote-devices/query", bytes.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("UNAUTHORIZED_PEER")) {
			t.Errorf("%s: got %d %s", name, w.Code, w.Body)
		}
	}
	// A cluster peer whose forwarded origin matches it is served.
	peer := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	r := httptest.NewRequest(http.MethodPost, "/v1/peer/remote-devices/query", bytes.NewReader(body))
	r = r.WithContext(auth.WithPrincipal(r.Context(), peer))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("peer: got %d %s", w.Code, w.Body)
	}
}

func TestPrincipalFromCaller(t *testing.T) {
	transport := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	bad := map[string]*nexusv1.PeerCallerIdentity{
		"nil":      nil,
		"empty":    {OriginNodeId: "c"},
		"loopback": {Subject: "x", AuthMethod: "loopback", OriginNodeId: "c"},
		"origin":   {Subject: "x", AuthMethod: "oidc", OriginNodeId: "b"},
		"scopes":   {Subject: "x", AuthMethod: "api_key", OriginNodeId: "c", CredentialScopes: []string{"vm:read"}},
	}
	for name, c := range bad {
		if _, code, err := PrincipalFromCaller(c, transport); err == nil || RemoteDevicePeerStatus(code) != http.StatusForbidden {
			t.Errorf("%s: want 403 refusal, got code %v err %v", name, code, err)
		}
	}
	p, _, err := PrincipalFromCaller(caller, transport)
	if err != nil || p.Subject != "oidc:u1" || p.AuthMethod != "oidc" {
		t.Fatalf("got %+v %v", p, err)
	}
}

func TestResolveRemoteDeviceOwner(t *testing.T) {
	ctx := context.Background()
	mgr := emptyMgr()
	// Single peer owner.
	peers := &fakePeers{self: "c", answers: map[string]*nexusv1.QueryLocalRemoteDevicesResponse{
		"a": {NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}},
		"b": {NodeId: "b"},
	}}
	o, _, err := ResolveRemoteDeviceOwner(ctx, mgr, peers, caller, "d1")
	if err != nil || o.Local || o.NodeID != "a" {
		t.Fatalf("got %+v %v", o, err)
	}
	// Two claimants: ambiguous, never the first.
	peers.answers["b"] = &nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "b", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "b")}}
	if _, code, err := ResolveRemoteDeviceOwner(ctx, mgr, peers, caller, "d1"); err == nil || RemoteDevicePeerStatus(code) != http.StatusConflict {
		t.Fatalf("ambiguous: got %v %v", code, err)
	}
	// Unreachable peer: fail closed with 503, not a guessed owner or 404.
	peers.answers["b"] = &nexusv1.QueryLocalRemoteDevicesResponse{NodeId: "b"}
	peers.fail = map[string]bool{"x": true}
	if _, code, err := ResolveRemoteDeviceOwner(ctx, mgr, peers, caller, "d1"); err == nil || RemoteDevicePeerStatus(code) != http.StatusServiceUnavailable {
		t.Fatalf("unavailable: got %v %v", code, err)
	}
	// Nobody: distinct device-not-found 404.
	peers.fail = nil
	_, code, err := ResolveRemoteDeviceOwner(ctx, mgr, peers, caller, "nope")
	if err == nil || RemoteDevicePeerStatus(code) != http.StatusNotFound || err.Error() != "remote device nope not found" {
		t.Fatalf("not found: got %v %v", code, err)
	}
}

func TestPublicListMergesPeersWithoutFencingFields(t *testing.T) {
	peers := &fakePeers{self: "c", answers: map[string]*nexusv1.QueryLocalRemoteDevicesResponse{
		"a": {NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}},
	}, fail: map[string]bool{"x": true}}
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, peers)
	r := httptest.NewRequest(http.MethodGet, "/v1/remote-devices", nil)
	r.Header.Set("X-Nexus-Forwarded-By", "a")
	r.Header.Set("X-Nexus-Via", "a")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	var list nexusv1.RemoteDeviceList
	if err := wire.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Devices) != 1 || list.Devices[0].GetId() != "d1" {
		t.Fatalf("got %v", w.Body)
	}
	if bytes.Contains(w.Body.Bytes(), []byte("secret-lease")) || bytes.Contains(w.Body.Bytes(), []byte("generation")) {
		t.Fatalf("fencing fields leaked: %s", w.Body)
	}
}

func TestPeerLeaseRoutesBoundary(t *testing.T) {
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, &fakePeers{self: "a"})
	peerC := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	send := func(p *auth.Principal, method string, m interface{}) *httptest.ResponseRecorder {
		var b []byte
		switch v := m.(type) {
		case *nexusv1.PeerLeaseRemoteDeviceRequest:
			b, _ = wire.Marshal(v)
		case *nexusv1.PeerExtendRemoteDeviceLeaseRequest:
			b, _ = wire.Marshal(v)
		case *nexusv1.PeerUnleaseRemoteDeviceRequest:
			b, _ = wire.Marshal(v)
		}
		r := httptest.NewRequest(method, "/v1/peer/remote-devices/d1/lease", bytes.NewReader(b))
		if p != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), *p))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	ok := &nexusv1.PeerCallerIdentity{Subject: "oidc:u1", AuthMethod: "oidc", OriginNodeId: "c"}
	msgs := map[string]interface{}{
		http.MethodPost:   &nexusv1.PeerLeaseRemoteDeviceRequest{Caller: ok},
		http.MethodPatch:  &nexusv1.PeerExtendRemoteDeviceLeaseRequest{Caller: ok, Request: &nexusv1.ExtendRemoteDeviceLeaseRequest{TtlSec: 30}, ExpectedLeaseId: "l", ExpectedLeaseGeneration: 1},
		http.MethodDelete: &nexusv1.PeerUnleaseRemoteDeviceRequest{Caller: ok, LeaseId: "l", LeaseGeneration: 1},
	}
	for method, m := range msgs {
		for name, p := range map[string]auth.Principal{
			"oidc":    {Subject: "u1", AuthMethod: "oidc"},
			"agent":   {Subject: "agent:x", AuthMethod: "mtls"},
			"api_key": {Subject: "k", AuthMethod: "api_key"},
		} {
			if w := send(&p, method, m); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("UNAUTHORIZED_PEER")) {
				t.Errorf("%s %s: %d %s", method, name, w.Code, w.Body)
			}
		}
		// The device is not connected here: an admitted peer call reaches
		// the manager and gets a typed 404, not a 403.
		if w := send(&peerC, method, m); w.Code != http.StatusNotFound {
			t.Errorf("%s admitted peer: %d %s", method, w.Code, w.Body)
		}
	}
	// Origin node must match the transport peer.
	wrong := &nexusv1.PeerLeaseRemoteDeviceRequest{Caller: &nexusv1.PeerCallerIdentity{Subject: "oidc:u1", AuthMethod: "oidc", OriginNodeId: "b"}}
	if w := send(&peerC, http.MethodPost, wrong); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("UNAUTHORIZED_PEER")) {
		t.Errorf("origin mismatch: %d %s", w.Code, w.Body)
	}
	// A forwarded loopback caller is refused.
	lb := &nexusv1.PeerLeaseRemoteDeviceRequest{Caller: &nexusv1.PeerCallerIdentity{Subject: "x", AuthMethod: "loopback", OriginNodeId: "c"}}
	if w := send(&peerC, http.MethodPost, lb); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("FORBIDDEN")) {
		t.Errorf("loopback: %d %s", w.Code, w.Body)
	}
}

func TestPrincipalFromCallerAuthMethodAllowlist(t *testing.T) {
	transport := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	for _, m := range []string{"loopback", "node", "peer_token", "unauthenticated", "bogus"} {
		c := &nexusv1.PeerCallerIdentity{Subject: "x", AuthMethod: m, OriginNodeId: "c"}
		if _, code, err := PrincipalFromCaller(c, transport); err == nil || RemoteDevicePeerStatus(code) != http.StatusForbidden {
			t.Errorf("%s: want 403 refusal, got code %v err %v", m, code, err)
		}
	}
	for _, m := range []string{"oidc", "mtls", "api_key", "apikey"} {
		c := &nexusv1.PeerCallerIdentity{Subject: "x", AuthMethod: m, OriginNodeId: "c"}
		if _, _, err := PrincipalFromCaller(c, transport); err != nil {
			t.Errorf("%s: refused: %v", m, err)
		}
	}
	// The unauthenticated marker is accepted only by a node without auth.
	c := &nexusv1.PeerCallerIdentity{Subject: "node:c", AuthMethod: unauthenticatedAuthMethod, OriginNodeId: "c"}
	if _, _, err := PrincipalFromCaller(c, auth.Principal{}); err != nil {
		t.Fatalf("auth-disabled node refused the unauthenticated marker: %v", err)
	}
}

func TestLoopbackCallerIsNeverForwardedAsNode(t *testing.T) {
	peers := &fakePeers{self: "c"}
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "local", AuthMethod: "loopback"})
	fwd := publicCallerIdentity(ctx, peers)
	if fwd.GetAuthMethod() != "loopback" {
		t.Fatalf("loopback forwarded as %q", fwd.GetAuthMethod())
	}
	transport := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	if _, code, err := PrincipalFromCaller(fwd, transport); err == nil || RemoteDevicePeerStatus(code) != http.StatusForbidden {
		t.Fatalf("forwarded loopback caller accepted: %v %v", code, err)
	}
	// Auth disabled entirely: the explicit unauthenticated marker.
	if got := publicCallerIdentity(context.Background(), peers); got.GetAuthMethod() != unauthenticatedAuthMethod {
		t.Fatalf("auth-disabled identity = %q", got.GetAuthMethod())
	}
}

func TestPublicCallerIdentityKeepsRelayedOrigin(t *testing.T) {
	peers := &fakePeers{self: "a"}
	ctx := withForwardedCaller(auth.WithPrincipal(context.Background(), auth.Principal{Subject: "oidc:u1", AuthMethod: "oidc"}), caller)
	if got := publicCallerIdentity(ctx, peers); got.GetOriginNodeId() != "c" || got.GetSubject() != "oidc:u1" {
		t.Fatalf("relayed caller = %v, want origin c", got)
	}
}

func TestPeerRoutesRefuseLoopbackPrincipal(t *testing.T) {
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, &fakePeers{self: "a"})
	b, _ := wire.Marshal(&nexusv1.QueryLocalRemoteDevicesRequest{Caller: caller})
	req := httptest.NewRequest(http.MethodPost, "/v1/peer/remote-devices/query", bytes.NewReader(b))
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Subject: "local", AuthMethod: "loopback"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "UNAUTHORIZED_PEER") {
		t.Fatalf("loopback on peer query: %d %s", w.Code, w.Body)
	}
}

func TestPeerQueryHidesInvisibleDevicesAndFencing(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["user:viewer"], "capabilities": ["vm:read"]},
		{"principals": ["user:admin"], "capabilities": ["device:attach"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	policy := func(context.Context) (domain.Principal, domain.AppPolicy) {
		return auth.Principal{}, auth.AsAppPolicy(pe)
	}
	recs := func() []*nexusv1.LocalRemoteDeviceRecord {
		return []*nexusv1.LocalRemoteDeviceRecord{
			{Device: &nexusv1.RemoteDevice{Id: "rdev_other", Owner: "user:alice", Lease: &nexusv1.RemoteDeviceLease{LeaseId: "rdl_1", Lessee: "user:bob"}},
				ActiveLeaseId: "rdl_1", ActiveLeaseGeneration: 7},
			{Device: &nexusv1.RemoteDevice{Id: "rdev_mine", Owner: "user:viewer"}},
			{Device: &nexusv1.RemoteDevice{Id: "rdev_leased", Owner: "user:alice", Lease: &nexusv1.RemoteDeviceLease{LeaseId: "rdl_2", Lessee: "user:viewer"}},
				ActiveLeaseId: "rdl_2", ActiveLeaseGeneration: 9},
		}
	}
	viewer := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "user:viewer", AuthMethod: "oidc"})
	got := visibleRemoteDeviceRecords(viewer, policy, recs())
	if len(got) != 2 {
		t.Fatalf("viewer sees %d devices, want own + leased", len(got))
	}
	for _, r := range got {
		if r.GetDevice().GetId() == "rdev_other" {
			t.Fatal("viewer sees a device it neither owns nor leases")
		}
		if r.GetDevice().GetId() == "rdev_leased" && (r.GetActiveLeaseId() != "rdl_2" || r.GetActiveLeaseGeneration() != 9) {
			t.Fatal("lessee lost fencing fields for its own lease")
		}
	}
	// A caller who sees all devices but may neither extend nor end a lease
	// gets no fencing fields.
	pe2, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["user:user"], "capabilities": ["device:use"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	policy2 := func(context.Context) (domain.Principal, domain.AppPolicy) {
		return auth.Principal{}, auth.AsAppPolicy(pe2)
	}
	user := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "user:user", AuthMethod: "oidc"})
	for _, r := range visibleRemoteDeviceRecords(user, policy2, recs()) {
		if r.GetActiveLeaseId() != "" || r.GetActiveLeaseGeneration() != 0 {
			t.Fatalf("unauthorized caller got fencing fields for %s", r.GetDevice().GetId())
		}
	}
	// device:attach sees everything with fencing.
	admin := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "user:admin", AuthMethod: "oidc"})
	got = visibleRemoteDeviceRecords(admin, policy, recs())
	if len(got) != 3 || got[0].GetActiveLeaseGeneration() != 7 {
		t.Fatalf("admin view = %v", got)
	}
}
