// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// sessionAuthz answers a check with session grants by that list and its teams;
// any other check is allowed by a standing grant, so that falling back to one
// shows. wrong counts those and everything else Hive must not be asked.
type sessionAuthz struct {
	mu    sync.Mutex
	teams map[string][]string
	wrong []domain.RemoteDeviceAuthzRequest
}

func (h *sessionAuthz) CheckDeviceUse(_ context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.SessionGrants == nil || r.OwnerLend || r.Serial != "TAB" || r.Principal == "" {
		h.wrong = append(h.wrong, r)
	}
	if r.SessionGrants == nil {
		return true, "granted_agent", nil
	}
	if slices.Contains(r.SessionGrants.AgentIDs, r.Principal) {
		return true, "session_agent", nil
	}
	for _, team := range r.SessionGrants.TeamIDs {
		if slices.Contains(h.teams[team], r.Principal) {
			return true, "session_team", nil
		}
	}
	return false, "not_granted", nil
}

// liveCandidates lists the devices of a as the replicated ownership would.
type liveCandidates struct {
	*httpapi.PeerCrossNodeAttacher
	a *remotedev.Manager
}

func (s liveCandidates) Candidates(context.Context, domain.RemoteDeviceSelector) ([]remotedev.CrossNodeCandidate, error) {
	var out []remotedev.CrossNodeCandidate
	for _, d := range s.a.List() {
		out = append(out, remotedev.CrossNodeCandidate{NodeID: "a", DeviceID: d.ID, Kind: d.Kind, Serial: d.Serial, Owner: d.Owner, SessionOnly: d.SessionOnly})
	}
	return out, nil
}

// connectTab shares a session-only device on n as oidc:carol.
func connectTab(t *testing.T, n *testNode, serial string) (*websocket.Conn, string) {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(n.srv.URL, "http")+"/v1/remote-devices/connect", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	if err := ws.WriteJSON(map[string]any{"type": "register", "devices": []map[string]any{{"kind": "adb", "serial": serial, "label": "Tab", "session_only": true}}}); err != nil {
		t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m struct {
		Type    string `json:"type"`
		Devices []struct {
			ID string `json:"id"`
		} `json:"devices"`
	}
	for m.Type != "registered" {
		if err := ws.ReadJSON(&m); err != nil {
			t.Fatal(err)
		}
	}
	_ = ws.SetReadDeadline(time.Time{})
	return ws, m.Devices[0].ID
}

// sessionGrants calls the session-grants route of n as subject with the raw body.
func sessionGrants(t *testing.T, n *testNode, subject, method, id, body string) (int, *nexusv1.RemoteDeviceSessionGrants, string) {
	t.Helper()
	req, _ := http.NewRequest(method, n.srv.URL+"/v1/remote-devices/"+id+"/session-grants", strings.NewReader(body))
	req.Header.Set(hdrTestSubject, subject)
	req.Header.Set(hdrTestMethod, "oidc")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := &nexusv1.RemoteDeviceSessionGrants{}
	if resp.StatusCode == http.StatusOK {
		if err := wire.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	return resp.StatusCode, out, string(raw)
}

const carol = "oidc:carol"

func grantsBody(t *testing.T, agents []string, teams ...string) string {
	t.Helper()
	req := &nexusv1.PutRemoteDeviceSessionGrantsRequest{}
	for _, a := range agents {
		req.Grants = append(req.Grants, &nexusv1.RemoteDeviceSessionGrantee{Kind: "agent", Id: a})
	}
	for _, team := range teams {
		req.Grants = append(req.Grants, &nexusv1.RemoteDeviceSessionGrantee{Kind: "team", Id: team})
	}
	b, err := wire.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The device is on node A, the agents' VMs on B, and the owner talks to C.
func TestSessionGrantOwnerAndTeamRevocation(t *testing.T) {
	hive := &sessionAuthz{teams: map[string][]string{"team-1": {"agt_team"}}}
	nodes := newTestClusterWith(t, clusterOpts{authz: hive}, "a", "b", "c")
	a, b, c := nodes["a"], nodes["b"], nodes["c"]
	a.mgr.EnableAuthorityFeed()
	a.mgr.AuthorityUp()
	a.mgr.SetAttachBinder(a.mgr.LeaseAttachBinder(func(ctx context.Context) *nexusv1.PeerCallerIdentity {
		return httpapi.PublicCallerIdentity(ctx, a.peers)
	}))
	b.mgr.SetCrossNodeAttacher(liveCandidates{a: a.mgr, PeerCrossNodeAttacher: &httpapi.PeerCrossNodeAttacher{Peers: b.peers, Bridges: b.host,
		Caller: func(ctx context.Context) *nexusv1.PeerCallerIdentity {
			return httpapi.PublicCallerIdentity(ctx, b.peers)
		}}})
	b.host.OnBridgeEnded(b.mgr.CrossLeaseEnded)
	w := remotedev.NewEndpointWriter(t.TempDir(), nil)
	b.mgr.SetEndpointWriter(w)
	b.host.SetEndpointWriter(w)

	at := time.UnixMilli(1_000_000).UTC()
	var vms []*domain.VM
	b.vms.mu.Lock()
	for _, who := range []string{"direct", "team", "denied"} {
		vm, agent := "vm-"+who, "agt_"+who
		inst := remotedev.VMInstanceID(vm, at)
		if _, err := w.Prepare(vm, inst); err != nil {
			t.Fatal(err)
		}
		b.vms.deny[agent] = true
		b.vms.vms[vm] = remotedev.BridgeVM{ID: vm, InstanceID: inst, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: agent}
		vms = append(vms, &domain.VM{ID: vm, State: domain.VMStateRunning, StartedAt: &at, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: agent})
	}
	b.vms.mu.Unlock()
	var passes atomic.Int32
	b.mgr.StartStandingGrants(func(context.Context) ([]*domain.VM, error) { passes.Add(1); return vms, nil })
	// settle waits for a whole pass on B.
	settle := func() {
		t.Helper()
		for range 2 {
			n := passes.Load()
			b.mgr.WakeStandingGrants()
			waitUntil(t, "a pass on B", func() bool { return passes.Load() > n })
		}
	}
	endpoint := func(vm string) string { return b.mgr.EnvForVM(vm)["NEXUS_DEVICE_ADB"] }
	dial := func(vm string) net.Conn {
		t.Helper()
		waitUntil(t, "endpoint of "+vm, func() bool { return endpoint(vm) != "" })
		conn, err := net.DialTimeout("tcp", endpoint(vm), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(vm)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	echoed := func(conn net.Conn, want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v; want %q", buf, err, want)
		}
	}
	closed := func(conn net.Conn) {
		t.Helper()
		_, err := conn.Read(make([]byte, 1))
		if ne := net.Error(nil); err == nil || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("connection still open: %v", err)
		}
	}
	put := func(body string) *nexusv1.RemoteDeviceSessionGrants {
		t.Helper()
		_, list := doJSON(t, http.MethodGet, a.srv.URL+"/v1/remote-devices", nil)
		id := list["devices"].([]any)[0].(map[string]any)["id"].(string)
		code, out, raw := sessionGrants(t, c, carol, http.MethodPut, id, body)
		if code != http.StatusOK {
			t.Fatalf("put: %d %s", code, raw)
		}
		return out
	}

	tun, id := connectTab(t, a, "TAB")
	var maxOpen atomic.Int32
	go echoDevice(tun, &maxOpen)
	if _, list := doJSON(t, http.MethodGet, c.srv.URL+"/v1/remote-devices", nil); list["devices"].([]any)[0].(map[string]any)["session_only"] != true {
		t.Fatalf("list on C: %v", list)
	}

	// Only the owner sees or changes the list, on the device's node and
	// through another one.
	for _, n := range []*testNode{a, c} {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			if code, _, raw := sessionGrants(t, n, "oidc:mallory", method, id, grantsBody(t, []string{"agt_denied"})); code != http.StatusForbidden {
				t.Fatalf("%s by an outsider on %s: %d %s", method, n.id, code, raw)
			}
		}
		if code, g, raw := sessionGrants(t, n, carol, http.MethodGet, id, ""); code != http.StatusOK || g.GetDeviceId() != id || g.GetKind() != "adb" || g.GetSerial() != "TAB" || len(g.GetGrants()) != 0 {
			t.Fatalf("new share on %s: %d %s", n.id, code, raw)
		}
	}
	settle()
	if n := b.host.Active(); n != 0 {
		t.Fatalf("%d bridges for a new share", n)
	}

	agents := []string{"agt_direct", "agt_direct"}
	for i := range 1200 {
		agents = append(agents, fmt.Sprintf("agt_%04d", i))
	}
	if g := put(grantsBody(t, agents, "team-1", "team-1")); len(g.GetGrants()) != 1202 {
		t.Fatalf("%d grants, want 1202 without the duplicates", len(g.GetGrants()))
	}
	b.mgr.WakeStandingGrants() // the replicated view changed
	c1 := dial("vm-direct")
	echoed(c1, "vm-direct")
	c2 := dial("vm-team") // waits for its turn
	settle()
	if endpoint("vm-denied") != "" || b.host.Active() != 2 {
		t.Fatalf("denied agent at %q, %d bridges", endpoint("vm-denied"), b.host.Active())
	}
	_ = c1.Close()
	echoed(c2, "vm-team")

	// Out of the list: cut in use, and gone from B, which nobody told.
	put(grantsBody(t, []string{"agt_direct"}))
	closed(c2)
	waitUntil(t, "the endpoint to go", func() bool { return endpoint("vm-team") == "" })
	c1 = dial("vm-direct") // the disconnect kept it eligible
	echoed(c1, "vm-direct")
	_ = c1.Close()

	// Out of the team.
	put(grantsBody(t, []string{"agt_direct"}, "team-1"))
	b.mgr.WakeStandingGrants()
	c2 = dial("vm-team")
	echoed(c2, "vm-team")
	hive.mu.Lock()
	hive.teams = nil
	hive.mu.Unlock()
	a.mgr.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, AgentId: "agt_team"})
	closed(c2)
	waitUntil(t, "the endpoint to go", func() bool { return endpoint("vm-team") == "" })
	if _, g, _ := sessionGrants(t, c, carol, http.MethodGet, id, ""); len(g.GetGrants()) != 2 {
		t.Fatalf("grants after the team changed: %v", g)
	}

	// The share ends, and the next one starts with nobody.
	c1 = dial("vm-direct")
	echoed(c1, "vm-direct")
	_ = tun.Close()
	closed(c1)
	waitUntil(t, "every bridge to end", func() bool { return b.host.Active() == 0 && endpoint("vm-direct") == "" })
	_, id2 := connectTab(t, a, "TAB")
	if code, g, raw := sessionGrants(t, c, carol, http.MethodGet, id2, ""); code != http.StatusOK || id2 == id || len(g.GetGrants()) != 0 {
		t.Fatalf("next share: %d %s", code, raw)
	}
	settle()
	if n := b.host.Active(); n != 0 {
		t.Fatalf("%d bridges for the next share", n)
	}
	if n := maxOpen.Load(); n != 1 {
		t.Fatalf("%d streams at once", n)
	}
	hive.mu.Lock()
	defer hive.mu.Unlock()
	if len(hive.wrong) != 0 {
		t.Fatalf("authorizer asked %+v", hive.wrong)
	}
}

func TestSessionGrantsValidation(t *testing.T) {
	nodes := newTestCluster(t, "a", "c")
	a, c := nodes["a"], nodes["c"]
	_, tab := connectTab(t, a, "TAB")
	_, phone := connectDevice(t, a, "PHONE")
	for _, n := range []*testNode{a, c} {
		for _, tc := range []struct {
			name, method, id, body string
			want                   int
		}{
			{"get of a standing device", http.MethodGet, phone, "", http.StatusBadRequest},
			{"put on a standing device", http.MethodPut, phone, `{"grants":[{"kind":"agent","id":"agt_1"}]}`, http.StatusBadRequest},
			{"unknown device", http.MethodGet, "rdev_none", "", http.StatusNotFound},
			{"unknown kind", http.MethodPut, tab, `{"grants":[{"kind":"user","id":"x"}]}`, http.StatusBadRequest},
			{"no kind", http.MethodPut, tab, `{"grants":[{"id":"x"}]}`, http.StatusBadRequest},
			{"no id", http.MethodPut, tab, `{"grants":[{"kind":"agent","id":" "}]}`, http.StatusBadRequest},
			{"no body", http.MethodPut, tab, ``, http.StatusBadRequest},
			{"not JSON", http.MethodPut, tab, `x`, http.StatusBadRequest},
			{"too large", http.MethodPut, tab, `{"grants":[{"kind":"agent","id":"` + strings.Repeat("x", 16<<20) + `"}]}`, http.StatusRequestEntityTooLarge},
			{"one agent", http.MethodPut, tab, `{"grants":[{"kind":"agent","id":"agt_1"}]}`, http.StatusOK},
		} {
			if code, _, raw := sessionGrants(t, n, carol, tc.method, tc.id, tc.body); code != tc.want {
				t.Errorf("%s on %s: %d %.200s, want %d", tc.name, n.id, code, raw, tc.want)
			}
		}
		// A refused change leaves the list; an explicit empty one clears it.
		if code, g, _ := sessionGrants(t, n, carol, http.MethodPut, tab, `{"grants":[{"kind":"agent","id":"agt_2"},{"kind":"bad","id":"x"}]}`); code != http.StatusBadRequest {
			t.Fatalf("put: %d %v", code, g)
		}
		if _, g, _ := sessionGrants(t, n, carol, http.MethodGet, tab, ""); len(g.GetGrants()) != 1 || g.GetGrants()[0].GetId() != "agt_1" {
			t.Fatalf("grants on %s = %v", n.id, g)
		}
		if code, g, _ := sessionGrants(t, n, carol, http.MethodPut, tab, `{}`); code != http.StatusOK || len(g.GetGrants()) != 0 {
			t.Fatalf("clear on %s: %d %v", n.id, code, g)
		}
	}
}

// epochOwnership registers every device with epoch 5.
type epochOwnership struct{}

func (epochOwnership) Enabled() bool { return true }
func (epochOwnership) Read(context.Context, string) (remotedev.OwnershipRow, bool, error) {
	return remotedev.OwnershipRow{}, false, nil
}
func (epochOwnership) Claim(_ context.Context, r *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error) {
	return &nexusv1.ClaimRemoteDeviceOwnershipResponse{DeviceKey: r.GetDeviceKey(), DeviceId: r.GetDeviceId(), RegistrationEpoch: 5}, nil
}
func (epochOwnership) Release(context.Context, *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error {
	return nil
}
func (epochOwnership) Renew(context.Context, *nexusv1.RenewRemoteDeviceOwnershipRequest) error {
	return nil
}
func (epochOwnership) SyncLeaseProjection(_ context.Context, r *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error) {
	return r.GetExpectedProjectionRevision() + 1, nil
}

// The peer routes take a forwarded owner only, and a standing-grant caller
// learns the list of one session-only device and nothing about its leases.
func TestSessionGrantsPeerRoutes(t *testing.T) {
	a := newTestCluster(t, "a", "b")["a"]
	a.mgr.SetOwnership(epochOwnership{}, "a")
	_, tab := connectTab(t, a, "TAB")
	_, phone := connectDevice(t, a, "PHONE")
	user := func(subject, origin string) *nexusv1.PeerCallerIdentity {
		return &nexusv1.PeerCallerIdentity{Subject: subject, AuthMethod: "oidc", OriginNodeId: origin}
	}
	put := &nexusv1.PutRemoteDeviceSessionGrantsRequest{Grants: []*nexusv1.RemoteDeviceSessionGrantee{{Kind: "agent", Id: "agt_1"}}}
	path := "/v1/peer/remote-devices/" + tab + "/session-grants"
	for _, tc := range []struct {
		name, method, path string
		body               wireMsg
		want               int
	}{
		{"owner puts", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b"), Request: put, ExpectedRegistrationEpoch: 5}, http.StatusOK},
		{"owner reads", http.MethodPost, path + "/query", &nexusv1.PeerGetRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b")}, http.StatusOK},
		{"outsider puts", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: user("oidc:mallory", "b"), Request: put}, http.StatusForbidden},
		{"outsider reads", http.MethodPost, path + "/query", &nexusv1.PeerGetRemoteDeviceSessionGrantsRequest{Caller: user("oidc:mallory", "b")}, http.StatusForbidden},
		{"no caller", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Request: put}, 0},
		{"no request", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b")}, http.StatusBadRequest},
		{"standing caller puts", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: standingCaller(carol, "b"), Request: put}, 0},
		{"another registration", http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b"), Request: put, ExpectedRegistrationEpoch: 7}, http.StatusConflict},
		{"another registration read", http.MethodPost, path + "/query", &nexusv1.PeerGetRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b"), ExpectedRegistrationEpoch: 7}, http.StatusConflict},
		{"standing query for every device", http.MethodPost, "/v1/peer/remote-devices/query", &nexusv1.QueryLocalRemoteDevicesRequest{Caller: standingCaller("agt_1", "b")}, http.StatusForbidden},
		{"standing query of another node", http.MethodPost, "/v1/peer/remote-devices/query", &nexusv1.QueryLocalRemoteDevicesRequest{Caller: standingCaller("agt_1", "c"), DeviceId: tab}, 0},
	} {
		code, raw := peerCall(t, "b", a.srv.URL, tc.method, tc.path, tc.body)
		if code != tc.want && (tc.want != 0 || code < 400 || code >= 500) {
			t.Errorf("%s: %d %s, want %d", tc.name, code, raw, tc.want)
		}
	}
	// A public caller is no node.
	if code, _ := peerCall(t, "", a.srv.URL, http.MethodPut, path, &nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: user(carol, "b"), Request: put}); code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Errorf("a user on a peer route: %d", code)
	}

	query := func(caller *nexusv1.PeerCallerIdentity, id string) []*nexusv1.LocalRemoteDeviceRecord {
		t.Helper()
		code, raw := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/query", &nexusv1.QueryLocalRemoteDevicesRequest{Caller: caller, DeviceId: id})
		var resp nexusv1.QueryLocalRemoteDevicesResponse
		if code != http.StatusOK || wire.Unmarshal(raw, &resp) != nil {
			t.Fatalf("query: %d %s", code, raw)
		}
		return resp.GetDevices()
	}
	if recs := query(standingCaller("agt_1", "b"), tab); len(recs) != 1 || !recs[0].GetDevice().GetSessionOnly() || recs[0].GetActiveLeaseId() != "" || len(recs[0].GetSessionGrants().GetGrants()) != 1 {
		t.Fatalf("standing query = %v", recs)
	}
	if recs := query(standingCaller("agt_1", "b"), phone); len(recs) != 0 {
		t.Fatalf("standing query of a standing device = %v", recs)
	}
	// The query for a user, by device or for all of them, never has the list.
	for _, subject := range []string{carol, "oidc:mallory"} {
		for _, id := range []string{tab, ""} {
			found := false
			for _, rec := range query(user(subject, "b"), id) {
				found = found || rec.GetDevice().GetId() == tab
				if rec.GetSessionGrants() != nil {
					t.Errorf("query of %q by %s has session grants: %v", id, subject, rec)
				}
			}
			if !found {
				t.Errorf("query of %q by %s is without the device", id, subject)
			}
		}
	}
}

// As for /lease, a device two nodes claim is ambiguous, and one whose node
// can't be reached is unavailable, not missing.
func TestSessionGrantsRoutingFailures(t *testing.T) {
	a := newRDevServer(t, "")
	peers := &dirPeers{httpPeers: httpPeers{self: "c", urls: map[string]string{"a": a.srv.URL, "a2": a.srv.URL}}, calls: map[string]int{}}
	a.connect("?owner=alice", "SER1")
	id := a.mgr.List()[0].ID
	mgr := remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(mgr.Close)
	mux := http.NewServeMux()
	httpapi.RegisterClusterRemoteDeviceRoutes(mux, mgr, nil, peers)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	want := func(id string, status int, text string) {
		t.Helper()
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			req, _ := http.NewRequest(method, srv.URL+"/v1/remote-devices/"+id+"/session-grants", bytes.NewReader([]byte(`{}`)))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != status || !strings.Contains(string(raw), text) {
				t.Errorf("%s %s: %d %s, want %d %s", method, id, resp.StatusCode, raw, status, text)
			}
		}
	}
	want(id, http.StatusConflict, "claimed by more than one node")
	peers.active = true
	peers.rows = []consensus.ClusterRemoteDevice{{DeviceKey: "k", DeviceID: "rdev_lost", OwnerNodeID: "gone", Active: true, RegistrationEpoch: 3}}
	want("rdev_lost", http.StatusServiceUnavailable, "unavailable")
}
