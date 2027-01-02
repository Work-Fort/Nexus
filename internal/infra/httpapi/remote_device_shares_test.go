// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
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
