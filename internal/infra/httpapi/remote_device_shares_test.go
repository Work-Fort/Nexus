// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// shareLog records the share events of every node.
type shareLog struct {
	mu  sync.Mutex
	evs []domain.RemoteDeviceShareEvent
}

func (l *shareLog) NotifyRemoteDeviceShare(_ context.Context, ev domain.RemoteDeviceShareEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evs = append(l.evs, ev)
	return nil
}

func (l *shareLog) events() []domain.RemoteDeviceShareEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]domain.RemoteDeviceShareEvent(nil), l.evs...)
}

// lendAuthz allows every check, as what was asked.
type lendAuthz struct{}

func (lendAuthz) CheckDeviceUse(_ context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	if r.SessionGrants != nil {
		return true, domain.ReasonSessionAgent, nil
	}
	return true, remotedev.ReasonOwnerLend, nil
}

// The owner talks to node C, the device is on A and the agent's VM on B.
func TestLendToAgentJourneyAcrossNodes(t *testing.T) {
	shares := &shareLog{}
	nodes := newTestClusterWith(t, clusterOpts{authz: lendAuthz{}, shares: shares}, "a", "b", "c")
	a, b, c := nodes["a"], nodes["b"], nodes["c"]
	b.vms.mu.Lock()
	b.vms.vms["vm-1"] = remotedev.BridgeVM{ID: "vm-1", InstanceID: "vm-1@1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "agt_1", RunsAs: "agt_1"}
	b.vms.mu.Unlock()
	_, id := connectTab(t, a, "TAB")
	lease := func(method string, body map[string]any) { // as carol
		t.Helper()
		if code, out := doJSON(t, method, c.srv.URL+"/v1/remote-devices/"+id+"/lease", body); code/100 != 2 {
			t.Fatalf("%s lease: %d %v", method, code, out)
		}
	}
	put := func(notify bool, agents ...string) {
		t.Helper()
		req := &nexusv1.PutRemoteDeviceSessionGrantsRequest{NotifyDirect: notify}
		for _, id := range agents {
			req.Grants = append(req.Grants, &nexusv1.RemoteDeviceSessionGrantee{Kind: "agent", Id: id})
		}
		body, err := wire.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if code, _, raw := sessionGrants(t, c, carol, http.MethodPut, id, string(body)); code != http.StatusOK {
			t.Fatalf("put: %d %s", code, raw)
		}
	}
	want := func(n int, action, recipient, scope string) domain.RemoteDeviceShareEvent {
		t.Helper()
		waitUntil(t, action+" "+recipient, func() bool { return len(shares.events()) >= n })
		evs := shares.events()
		ev := evs[len(evs)-1]
		if len(evs) != n || ev.Action != action || ev.Recipient != recipient || ev.Scope != scope || ev.DeviceID != id || ev.Sharer != carol {
			t.Fatalf("events = %+v, want the last of %d to be %s %s %s", evs, n, action, recipient, scope)
		}
		return ev
	}

	put(false, "agt_1") // quiet
	lease(http.MethodPost, map[string]any{"vm_id": "vm-1", "until_revoked": true})
	lent := want(1, "shared", "agt_1", "lease")
	lease(http.MethodPatch, map[string]any{"ttl_sec": 600})
	lease(http.MethodDelete, nil)
	if ended := want(2, "revoked", "agt_1", "lease"); ended.Version != lent.Version {
		t.Fatalf("versions %q and %q", lent.Version, ended.Version)
	}

	// notify_direct reaches the device's node. agt_2 runs nowhere, so it is told
	// after the grace.
	put(true, "agt_1", "agt_2")
	listed := want(3, "shared", "agt_2", "session")
	put(true, "agt_1")
	if ended := want(4, "revoked", "agt_2", "session"); ended.Version != listed.Version || listed.Version == lent.Version {
		t.Fatalf("versions %q, %q and %q", lent.Version, listed.Version, ended.Version)
	}
}

// endpointLog also records whether the agent's VM had an endpoint as it was told.
type endpointLog struct {
	shareLog
	ready func() bool
	had   []bool
}

func (l *endpointLog) NotifyRemoteDeviceShare(ctx context.Context, ev domain.RemoteDeviceShareEvent) error {
	l.mu.Lock()
	l.had = append(l.had, l.ready())
	l.mu.Unlock()
	return l.shareLog.NotifyRemoteDeviceShare(ctx, ev)
}

// The device is on A and the agent's VM on B, which attaches it by itself over the
// real peer routes. That tells the agent only of a direct share: never of what a
// standing grant attaches, nor of a device that comes back.
func TestLendToAgentJourneyAttachedAcrossNodes(t *testing.T) {
	shares := &endpointLog{}
	nodes := newTestClusterWith(t, clusterOpts{authz: &sessionAuthz{}, shares: shares}, "a", "b")
	a, b := nodes["a"], nodes["b"]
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
	inst := remotedev.VMInstanceID("vm-1", at)
	if _, err := w.Prepare("vm-1", inst); err != nil {
		t.Fatal(err)
	}
	// Runs before the directory goes: what ends after that finds no run to write to.
	t.Cleanup(func() { w.Remove("vm-1") })
	b.vms.mu.Lock()
	b.vms.vms["vm-1"] = remotedev.BridgeVM{ID: "vm-1", InstanceID: inst, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "agt_1"}
	b.vms.mu.Unlock()
	var up atomic.Bool
	b.mgr.StartStandingGrants(func(context.Context) ([]*domain.VM, error) {
		if !up.Load() {
			return nil, nil
		}
		return []*domain.VM{{ID: "vm-1", State: domain.VMStateRunning, StartedAt: &at, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "agt_1"}}, nil
	})
	attached := func() bool { return b.mgr.EnvForVM("vm-1")["NEXUS_DEVICE_ADB"] != "" }
	shares.ready = attached
	wantAttached := func(what string) {
		t.Helper()
		b.mgr.WakeStandingGrants() // the replicated view changed
		waitUntil(t, what, attached)
	}
	wantDetached := func() {
		t.Helper()
		waitUntil(t, "the endpoint to go", func() bool { return !attached() })
	}
	share := func(id string) {
		t.Helper()
		body, err := wire.Marshal(&nexusv1.PutRemoteDeviceSessionGrantsRequest{NotifyDirect: true,
			Grants: []*nexusv1.RemoteDeviceSessionGrantee{{Kind: "agent", Id: "agt_1"}}})
		if err != nil {
			t.Fatal(err)
		}
		if code, _, raw := sessionGrants(t, a, carol, http.MethodPut, id, string(body)); code != http.StatusOK {
			t.Fatalf("put: %d %s", code, raw)
		}
	}
	// quiet outlasts the second between an attach across nodes and its notice.
	quiet := func(what string, n int) {
		t.Helper()
		time.Sleep(1200 * time.Millisecond)
		if evs := shares.events(); len(evs) != n {
			t.Fatalf("%s: events = %+v, want %d", what, evs, n)
		}
	}

	up.Store(true)
	tun, _ := connectDevice(t, a, "PHONE")
	wantAttached("the standing grant's attach")
	_ = tun.Close()
	wantDetached()
	tun, _ = connectDevice(t, a, "PHONE")
	wantAttached("the attach of the device that came back")
	quiet("standing grant", 0)
	_ = tun.Close()
	wantDetached()

	// A direct share with the running agent: once, when it has the endpoint.
	tun, id := connectTab(t, a, "TAB")
	share(id)
	wantAttached("the direct share's attach")
	waitUntil(t, "the notice", func() bool { return len(shares.events()) == 1 })
	_ = tun.Close()
	waitUntil(t, "the end of the share", func() bool { return len(shares.events()) == 2 })
	wantDetached()
	evs := shares.events()
	if evs[0].Action != "shared" || evs[1].Action != "revoked" || evs[0].DeviceID != id || evs[0].Recipient != "agt_1" ||
		evs[0].Scope != "session" || evs[0].Version != evs[1].Version {
		t.Fatalf("events = %+v", evs)
	}
	_, _ = connectTab(t, a, "TAB") // back, but shared with nobody
	b.mgr.WakeStandingGrants()
	quiet("reconnected after a direct share", 2)

	// With a dormant agent: once, and not again when it attaches.
	up.Store(false)
	_, id = connectTab(t, a, "TAB2")
	share(id)
	waitUntil(t, "the notice that wakes it", func() bool { return len(shares.events()) == 3 })
	up.Store(true)
	wantAttached("the woken agent's attach")
	quiet("woken", 3)
	shares.mu.Lock()
	defer shares.mu.Unlock()
	if !shares.had[0] || shares.had[2] {
		t.Fatalf("had an endpoint when told: %v", shares.had)
	}
}
