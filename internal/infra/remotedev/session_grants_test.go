// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// sessionHive answers as Hive does: a check with session grants by that list
// and its teams alone, any other by its standing grants, which allow everybody
// here, so that a check in the wrong mode shows.
type sessionHive struct {
	mu    sync.Mutex
	teams map[string][]string
	reqs  []domain.RemoteDeviceAuthzRequest
}

func (h *sessionHive) CheckDeviceUse(_ context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, r)
	if r.SessionGrants == nil {
		return true, "granted_agent", nil
	}
	if slices.Contains(r.SessionGrants.AgentIDs, r.Principal) {
		return true, domain.ReasonSessionAgent, nil
	}
	for _, team := range r.SessionGrants.TeamIDs {
		if slices.Contains(h.teams[team], r.Principal) {
			return true, domain.ReasonSessionTeam, nil
		}
	}
	return false, "not_granted", nil
}

func (h *sessionHive) setTeam(team string, agents ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.teams[team] = agents
}

func (h *sessionHive) requests() []domain.RemoteDeviceAuthzRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.reqs)
}

// wantSessionChecks fails unless every check was about serial, in the
// session-grant mode.
func (h *sessionHive) wantSessionChecks(t *testing.T, serial string) {
	t.Helper()
	reqs := h.requests()
	if len(reqs) == 0 {
		t.Fatal("the authorizer was never asked")
	}
	for _, r := range reqs {
		if r.SessionGrants == nil || r.OwnerLend || r.Serial != serial || r.Owner != "alice" || r.Principal == "" || r.CallerAuthorization != "" {
			t.Fatalf("authorizer asked %+v", r)
		}
	}
}

func tab(serial string) RegisteredDevice {
	return RegisteredDevice{Kind: "adb", Serial: serial, Label: "Tab", SessionOnly: true}
}

func grantees(agents []string, teams ...string) domain.SessionDeviceGrants {
	return domain.SessionDeviceGrants{AgentIDs: agents, TeamIDs: teams}
}

func (e *testEnv) put(t *testing.T, id string, g domain.SessionDeviceGrants) {
	t.Helper()
	if _, _, err := e.m.PutSessionGrants(id, 0, g, false, nil); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) wantGrants(t *testing.T, id string, agents, teams int) {
	t.Helper()
	if _, g, err := e.m.SessionGrants(id, nil); err != nil || len(g.AgentIDs) != agents || len(g.TeamIDs) != teams {
		t.Fatalf("grants = %+v, %v; want %d agents and %d teams", g, err, agents, teams)
	}
}

// The owner's routes, and the same over two nodes with real connections, are
// in TestSessionGrantOwnerAndTeamRevocation of package httpapi.
func TestSessionGrantOwnerAndTeamRevocation(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		hive := &sessionHive{teams: map[string][]string{"team-1": {"agt_team"}}}
		e := newEnv(t, func(o *Options) { o.Authz = hive })
		e.m.EnableAuthorityFeed()
		e.m.AuthorityUp()
		f := newFleet(t, e.m)
		c := e.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		p := startPhone(c)
		if d, _ := e.m.Get(id); !d.SessionOnly {
			t.Fatal("session_only lost by the registration")
		}
		f.start("vm-direct", "agt_direct", "flow")
		f.start("vm-team", "agt_team", "flow")
		f.start("vm-denied", "agt_denied", "flow")
		f.settle()
		// A new share allows nobody, and no standing grant is asked about.
		e.wantGrants(t, id, 0, 0)
		if vms := attachedVMs(e.m, id); vms != "" || len(hive.requests()) != 0 {
			t.Fatalf("new share: attached to %q after %d checks", vms, len(hive.requests()))
		}

		agents := []string{"agt_direct", "agt_direct"}
		for i := range 1200 {
			agents = append(agents, fmt.Sprintf("agt_%04d", i))
		}
		e.put(t, id, grantees(agents, "team-1", "team-1"))
		e.wantGrants(t, id, 1201, 1)
		c1 := f.connect("vm-direct")
		exchange(t, c1, "direct")
		c2 := f.connect("vm-team")
		wantWaiting(t, e.m, id, 1)
		if f.endpoints("vm-denied") != 0 {
			t.Fatal("an agent that is not listed got the device")
		}
		// Turns: a disconnect ends the use, not the eligibility.
		_ = c1.Close()
		exchange(t, c2, "team")
		_ = c2.Close()
		c1 = f.connect("vm-direct")
		exchange(t, c1, "direct again")
		_ = c1.Close()
		c2 = f.connect("vm-team")
		exchange(t, c2, "team again")

		// Removed from the list: cut while in use, the other one is not.
		e.put(t, id, grantees([]string{"agt_direct"}))
		wantClosed(t, c2)
		f.wantDetached("vm-team")
		c1 = f.connect("vm-direct")
		exchange(t, c1, "still listed")
		// A change that keeps the holder does not cut it.
		e.put(t, id, grantees([]string{"agt_direct"}, "team-1"))
		exchange(t, c1, "kept")
		_ = c1.Close()
		eventually(t, func() bool { return holder(e.m, id) == "" }, "device free")
		if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job", Principal: "agt_denied", Lessee: "agt_denied"}); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("lease of an agent that is not listed: %v", err)
		}

		// Out of the team: cut, though the team is still listed.
		c2 = f.connect("vm-team")
		exchange(t, c2, "member")
		hive.setTeam("team-1")
		e.m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, "agt_team"))
		wantClosed(t, c2)
		f.wantDetached("vm-team")
		e.wantGrants(t, id, 1, 1)
		f.wantAttached("vm-direct")

		// The end of the share ends every use and the list.
		c1 = f.connect("vm-direct")
		exchange(t, c1, "last")
		c.wmu.Lock()
		_ = c.ws.WriteJSON(map[string]any{"type": msgRegister, "devices": []RegisteredDevice{}})
		c.wmu.Unlock()
		wantClosed(t, c1)
		f.wantDetached("vm-direct")
		if _, _, err := e.m.SessionGrants(id, nil); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
			t.Fatalf("list after the share: %v", err)
		}
		p.check(t)
		hive.wantSessionChecks(t, "TAB")

		asked := len(hive.requests())
		id2 := e.dial("alice").register(tab("TAB"))[0].ID
		f.settle()
		e.wantGrants(t, id2, 0, 0)
		if vms := attachedVMs(e.m, id2); id2 == id || vms != "" || len(hive.requests()) != asked {
			t.Fatalf("share %s after %s: attached to %q after %d new checks", id2, id, vms, len(hive.requests())-asked)
		}
	})

	t.Run("cross-node", func(t *testing.T) {
		hive := &sessionHive{teams: map[string][]string{"team-1": {"agt_team"}}}
		a, b, f, at := crossFleet(t, hive)
		c := a.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		f.start("vm-direct", "agt_direct", "flow")
		f.start("vm-team", "agt_team", "flow")
		f.start("vm-denied", "agt_denied", "flow")
		f.settle()
		if n := at.host.Active(); n != 0 || len(hive.requests()) != 0 {
			t.Fatalf("new share: %d bridges after %d checks", n, len(hive.requests()))
		}
		a.put(t, id, grantees([]string{"agt_direct"}, "team-1"))
		b.m.WakeStandingGrants() // the replicated view changed
		f.wantAttached("vm-direct")
		f.wantAttached("vm-team")
		f.settle()
		if got := attachedVMs(a.m, id); got != "vm:vm-direct,vm:vm-team" {
			t.Fatalf("attached to %q", got)
		}
		// A revokes by itself: B is not asked.
		a.put(t, id, grantees([]string{"agt_direct"}))
		eventually(t, func() bool { return attachedVMs(a.m, id) == "vm:vm-direct" }, "the team's binding to end")
		c.register()
		if got := attachedVMs(a.m, id); got != "" {
			t.Fatalf("attached to %q after the share", got)
		}
		hive.wantSessionChecks(t, "TAB")
	})
}

// A device that is not session-only keeps its standing grants: it has no list,
// and its checks carry none.
func TestSessionGrantsNotOnStandingDevices(t *testing.T) {
	hive := &sessionHive{}
	e := newEnv(t, func(o *Options) { o.Authz = hive })
	f := newFleet(t, e.m)
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	if _, _, err := e.m.SessionGrants(id, nil); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("get: %v", err)
	}
	if _, _, err := e.m.PutSessionGrants(id, 0, grantees([]string{"agt_1"}), false, nil); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("put: %v", err)
	}
	f.start("vm1", "agt_1", "flow")
	f.wantAttached("vm1")
	for _, r := range hive.requests() {
		if r.SessionGrants != nil {
			t.Fatalf("standing check with a list: %+v", r)
		}
	}
	// As another kind of share it is another device, which allows nobody.
	id2 := c.register(tab("PHONE"))[0].ID
	f.wantDetached("vm1")
	f.settle()
	if vms := attachedVMs(e.m, id2); id2 == id || vms != "" {
		t.Fatalf("device %s after %s attached to %q", id2, id, vms)
	}
	e.wantGrants(t, id2, 0, 0)
}

func TestSessionGrantCheckRejectsWrongMode(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]json.RawMessage
	var reason string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		defer mu.Unlock()
		bodies = append(bodies, body)
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "reason": reason})
	}))
	defer srv.Close()
	answer := func(r string) { mu.Lock(); defer mu.Unlock(); reason = r }
	asked := func() int { mu.Lock(); defer mu.Unlock(); return len(bodies) }
	last := func() map[string]json.RawMessage { mu.Lock(); defer mu.Unlock(); return bodies[len(bodies)-1] }
	h, err := NewHiveAuthz(HiveAuthzConfig{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	list := grantees([]string{"agt_1"}, "team-1")
	check := func(g *domain.SessionDeviceGrants) (bool, error) {
		ok, _, err := h.CheckDeviceUse(context.Background(), domain.RemoteDeviceAuthzRequest{Principal: "agt_1", Kind: "adb", Serial: "TAB", Owner: "alice", SessionGrants: g})
		return ok, err
	}
	wrong := []string{"granted_agent", "granted_team", "owner_lend", "owner", "", "unknown"}

	t.Run("request", func(t *testing.T) {
		for _, good := range []string{"session_agent", "session_team"} {
			answer(good)
			if ok, err := check(&list); !ok || err != nil {
				t.Fatalf("%s: %v %v", good, ok, err)
			}
		}
		b := last()
		var g struct {
			AgentIDs []string `json:"agent_ids"`
			TeamIDs  []string `json:"team_ids"`
		}
		var res map[string]string
		if json.Unmarshal(b["session_grants"], &g) != nil || !slices.Equal(g.AgentIDs, list.AgentIDs) || !slices.Equal(g.TeamIDs, list.TeamIDs) ||
			json.Unmarshal(b["resource"], &res) != nil || res["serial"] != "TAB" || res["type"] != "device" || res["owner"] != "alice" ||
			string(b["capability"]) != `"device:use"` || string(b["principal"]) != `"agt_1"` {
			t.Fatalf("request = %s", b)
		}
		if _, set := b["owner_lend"]; set {
			t.Fatalf("owner_lend sent: %s", b)
		}
		for _, r := range wrong {
			answer(r)
			if ok, _ := check(&list); ok {
				t.Errorf("reason %q accepted", r)
			}
		}
	})
	t.Run("present empty is not absent", func(t *testing.T) {
		answer("granted_agent")
		if ok, _ := check(&domain.SessionDeviceGrants{}); ok {
			t.Fatal("an empty list allowed by a standing grant")
		}
		if got := string(last()["session_grants"]); got != "{}" {
			t.Fatalf("empty list sent as %q", got)
		}
		if ok, err := check(nil); !ok || err != nil {
			t.Fatalf("standing check: %v %v", ok, err)
		}
		if got, set := last()["session_grants"]; set {
			t.Fatalf("standing check with session_grants %s", got)
		}
	})
	t.Run("never an owner-lend", func(t *testing.T) {
		n := asked()
		answer("session_agent")
		for _, r := range []domain.RemoteDeviceAuthzRequest{
			{Principal: "agt_1", Kind: "adb", Serial: "TAB", Owner: "alice", SessionGrants: &list, OwnerLend: true},
			{Kind: "adb", Serial: "TAB", Owner: "alice", SessionGrants: &list, CallerAuthorization: "Bearer x"},
		} {
			if ok, _, _ := h.CheckDeviceUse(context.Background(), r); ok {
				t.Errorf("allowed %+v", r)
			}
		}
		if asked() != n {
			t.Fatal("the authorizer was asked")
		}
	})

	// The manager holds to the same with any authorizer.
	lease := func(e *testEnv, id, principal string) error {
		_, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job", Principal: principal, Lessee: principal})
		return err
	}
	t.Run("lease", func(t *testing.T) {
		stub := &fakeAuthz{}
		got := ""
		stub.allow = func(domain.RemoteDeviceAuthzRequest) (bool, string) { return true, got }
		e := newEnv(t, func(o *Options) { o.Authz = stub })
		id := e.dial("alice").register(tab("TAB"))[0].ID
		if err := lease(e, id, "agt_1"); !errors.Is(err, domain.ErrForbidden) || len(stub.requests()) != 0 {
			t.Fatalf("empty list: %v after %d checks", err, len(stub.requests()))
		}
		e.put(t, id, list)
		for _, got = range wrong {
			if err := lease(e, id, "agt_1"); !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("reason %q: %v", got, err)
			}
		}
		got = domain.ReasonSessionTeam
		if err := lease(e, id, "agt_1"); err != nil {
			t.Fatal(err)
		}
		for _, r := range stub.requests() {
			if r.OwnerLend || r.SessionGrants == nil || r.Serial != "TAB" {
				t.Fatalf("authorizer asked %+v", r)
			}
		}
		// The recheck after a change holds to it too.
		got = "granted_agent"
		e.put(t, id, list)
		eventually(t, func() bool { return attachedVMs(e.m, id) == "" }, "the lease to end")
	})
	t.Run("lent by the owner", func(t *testing.T) {
		hive := &sessionHive{}
		e := newEnv(t, func(o *Options) { o.Authz = hive })
		e.m.SetVMResolver(vmResolver("vm-1", ""))
		id := e.dial("alice").register(tab("TAB"))[0].ID
		lend := func() error {
			_, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, VMRef: "vm-1", OwnerLend: "alice"})
			return err
		}
		e.put(t, id, list)
		if err := lend(); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("lent to somebody who is not listed: %v", err)
		}
		e.put(t, id, grantees([]string{testVMOwner}))
		if err := lend(); err != nil {
			t.Fatal(err)
		}
		hive.wantSessionChecks(t, "TAB")
	})
	t.Run("authority unavailable", func(t *testing.T) {
		hive := &sessionHive{}
		e := newEnv(t, func(o *Options) { o.Authz = hive })
		id := e.dial("alice").register(tab("TAB"))[0].ID
		e.put(t, id, list)
		e.m.EnableAuthorityFeed() // and not connected yet
		if err := lease(e, id, "agt_1"); !errors.Is(err, domain.ErrForbidden) || len(hive.requests()) != 0 {
			t.Fatalf("feed down: %v after %d checks", err, len(hive.requests()))
		}
		srv.Close()
		if ok, err := check(&list); ok || err == nil {
			t.Fatalf("authorizer gone: %v %v", ok, err)
		}
		trusted := newEnv(t, nil)
		id = trusted.dial("alice").register(tab("TAB"))[0].ID
		trusted.put(t, id, list)
		if err := lease(trusted, id, "agt_1"); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("no authorizer: %v", err)
		}
	})
}

// A change of the list commits the device's projection again, which wakes the
// other nodes, and a change meant for an earlier registration is refused.
func TestSessionGrantChangeReachesOtherNodes(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Authz = &sessionHive{} })
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	id := e.dial("alice").register(tab("TAB"))[0].ID
	key := DeviceKey("alice", "adb", "TAB")
	epoch := own.row(key).Epoch
	_, before := own.projection(key)
	if _, _, err := e.m.PutSessionGrants(id, epoch, grantees([]string{"agt_1"}), false, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { _, rev := own.projection(key); return rev > before }, "the projection to be committed again")
	if _, _, err := e.m.PutSessionGrants(id, epoch+1, domain.SessionDeviceGrants{}, false, nil); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("stale epoch: %v", err)
	}
	e.wantGrants(t, id, 1, 0)

	// With a lease in progress, it is committed unchanged.
	if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job", Principal: "agt_1", Lessee: "agt_1", TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { l, _ := own.projection(key); return l != nil }, "the lease's projection")
	l, before := own.projection(key)
	e.put(t, id, grantees([]string{"agt_1", "agt_2"}))
	eventually(t, func() bool {
		now, rev := own.projection(key)
		return rev > before && now.GetLeaseId() == l.GetLeaseId()
	}, "the same lease committed again")
}
