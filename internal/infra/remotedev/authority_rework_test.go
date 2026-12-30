// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestAgentMatchesIdentifierSpace(t *testing.T) {
	for _, c := range []struct {
		agent, principal string
		want             bool
	}{
		{"agt_1", "agt_1", true},
		{"agt_1", "agt_2", false},
		{"", "agt_2", true},          // team change of a non-agent
		{"agt_1", "nexus-dev", true}, // not comparable: recheck
		{"agt_1", "", true},
	} {
		if got := agentMatches(c.agent, c.principal); got != c.want {
			t.Errorf("agentMatches(%q, %q) = %v, want %v", c.agent, c.principal, got, c.want)
		}
	}
}

// A lease whose principal is no Hive agent ID is rechecked on any agent event.
func TestAgentEventRechecksNonComparablePrincipal(t *testing.T) {
	az := &gatedAuthz{allow: allowAll}
	e, _, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	n := az.count()
	e.m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agt_42"))
	eventually(t, func() bool { return az.count() > n && !e.m.LeaseSuspended(l.LeaseID) }, "rechecked")
}

func TestRenewalRevalidates(t *testing.T) {
	var deny atomic.Bool
	az := &gatedAuthz{allow: func(int, domain.RemoteDeviceAuthzRequest) bool { return !deny.Load() }}
	e, _, id := feedEnv(t, az)
	ctx := context.Background()
	l, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Principal: "agt_1", Lessee: "agt_1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	// allowed: extended after a fresh check in the same mode
	n := az.count()
	if _, err := e.m.ExtendIf(ctx, ExtendRequest{DeviceID: id, TTL: 2 * time.Hour}, nil); err != nil {
		t.Fatalf("extend: %v", err)
	}
	if r := az.last(); az.count() != n+1 || r.Principal != "agt_1" || r.OwnerLend {
		t.Fatalf("renewal check = %+v (%d checks)", r, az.count()-n)
	}
	// feed down: refused without asking
	e.m.AuthorityDown("test")
	n = az.count()
	if _, err := e.m.ExtendIf(ctx, ExtendRequest{DeviceID: id, TTL: 3 * time.Hour}, nil); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("extend with feed down = %v", err)
	}
	if az.count() != n {
		t.Fatal("renewal asked the authorizer with the feed down")
	}
	e.m.AuthorityUp()
	eventually(t, func() bool { return !e.m.LeaseSuspended(l.LeaseID) }, "resumed")
	// denied: the lease ends
	deny.Store(true)
	var denied *domain.RemoteDeviceDeniedError
	if _, err := e.m.ExtendIf(ctx, ExtendRequest{DeviceID: id, TTL: 3 * time.Hour}, nil); !errors.As(err, &denied) {
		t.Fatalf("extend when denied = %v", err)
	}
	if d, _ := e.m.Get(id); d.Lease != nil {
		t.Fatalf("denied lease kept: %+v", d.Lease)
	}
}

// failingAuthz fails until ok is set; then it allows.
type failingAuthz struct {
	ok    atomic.Bool
	calls atomic.Int32
}

func (a *failingAuthz) CheckDeviceUse(context.Context, domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.calls.Add(1)
	if !a.ok.Load() {
		return false, "", errors.New("authorizer unreachable")
	}
	return true, "granted_agent", nil
}

func TestRecheckKeepsRetryingAndIsCancellable(t *testing.T) {
	prev := recheckBackoff
	recheckBackoff = func(int) time.Duration { return 5 * time.Millisecond }
	t.Cleanup(func() { recheckBackoff = prev })
	az := &failingAuthz{}
	az.ok.Store(true)
	e := newEnv(t, func(o *Options) { o.Authz = az })
	e.m.EnableAuthorityFeed()
	e.m.AuthorityUp()
	c := e.dial("alice")
	id := c.register(adb("A"))[0].ID
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agt_1", Lessee: "agt_1"})
	if err != nil {
		t.Fatal(err)
	}
	az.ok.Store(false)
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_POLICY})
	// well past the old 5-attempt limit, still suspended and still asking
	eventually(t, func() bool { return az.calls.Load() > 12 }, "keeps retrying")
	if !e.m.LeaseSuspended(l.LeaseID) {
		t.Fatal("failed check resumed the lease")
	}
	az.ok.Store(true)
	eventually(t, func() bool { return !e.m.LeaseSuspended(l.LeaseID) }, "resumed after the authorizer answered")
	e.m.mu.Lock()
	ll := e.m.leases[l.LeaseID]
	e.m.mu.Unlock()
	if ll == nil {
		t.Fatal("lease gone")
	}
	// The first recheck loop must have ended before the backoff is swapped.
	eventually(t, func() bool {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		return !ll.authority.checking
	}, "first recheck loop ended")

	// A long backoff ends at once on unlease.
	recheckBackoff = func(int) time.Duration { return time.Hour }
	az.ok.Store(false)
	// Count before the event: its loop may check and sleep before we look.
	n := az.calls.Load()
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 2, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_POLICY})
	eventually(t, func() bool { return az.calls.Load() > n }, "checked once")
	if err := e.m.Unlease(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		return !ll.authority.checking
	}, "recheck loop ended promptly")
}

// team_move (contract vectors): leaving team-1 then joining team-2 rechecks
// agt_1's lease; the first answer is void, the second denies, and the lease
// of agt_2 keeps serving throughout.
func TestTeamMoveRevokes(t *testing.T) {
	var mu sync.Mutex
	var gate chan struct{}
	inFl := make(chan struct{}, 8)
	var deny atomic.Bool
	az := &gatedAuthz{allow: func(_ int, r domain.RemoteDeviceAuthzRequest) bool { return !(deny.Load() && r.Principal == "agt_1") }}
	e, c, id := feedEnv(t, az)
	id2 := secondDevice(t, c, id)
	ctx := context.Background()
	granted, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Principal: "agt_1", Lessee: "agt_1"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id2, Principal: "agt_2", Lessee: "agt_2"})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gate = make(chan struct{})
	mu.Unlock()
	az.mu.Lock()
	az.gate, az.inFl = gate, inFl
	az.mu.Unlock()
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 6, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, AgentId: "agt_1", TeamId: "team-1"})
	<-inFl // the check for team-1 is out
	if !e.m.LeaseSuspended(granted.LeaseID) || e.m.LeaseSuspended(other.LeaseID) {
		t.Fatal("team-1 event: wrong leases suspended")
	}
	deny.Store(true) // the move takes away the basis of the grant
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 7, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, AgentId: "agt_1", TeamId: "team-2"})
	az.mu.Lock()
	az.gate = nil
	az.mu.Unlock()
	close(gate) // the first answer (allowed) is void; the second denies
	eventually(t, func() bool { d, _ := e.m.Get(id); return d.Lease == nil }, "lease revoked after the move")
	if e.m.LeaseSuspended(other.LeaseID) {
		t.Fatal("agt_2's lease suspended")
	}
}

// member_is_no_agent: a team change without an agent suspends every lease.
func TestTeamChangeWithoutAgentSuspendsAll(t *testing.T) {
	gate := make(chan struct{})
	az := &gatedAuthz{allow: allowAll}
	e, c, id := feedEnv(t, az)
	id2 := secondDevice(t, c, id)
	a, _ := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agt_1", Lessee: "agt_1"})
	b, _ := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id2, Principal: "agt_2", Lessee: "agt_2"})
	az.mu.Lock()
	az.gate = gate
	az.mu.Unlock()
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 6, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, TeamId: "team-1"})
	if !e.m.LeaseSuspended(a.LeaseID) || !e.m.LeaseSuspended(b.LeaseID) {
		t.Fatal("not all leases suspended")
	}
	az.mu.Lock()
	az.gate = nil
	az.mu.Unlock()
	close(gate)
	eventually(t, func() bool { return !e.m.LeaseSuspended(a.LeaseID) && !e.m.LeaseSuspended(b.LeaseID) }, "resumed")
}

// access_disabled: AGENT_ACCESS for the recipient of an owner-lend rechecks
// it as an owner-lend and ends it when denied.
func TestOwnerLendRecipientDisabledRevokes(t *testing.T) {
	az := &gatedAuthz{allow: func(_ int, r domain.RemoteDeviceAuthzRequest) bool { return r.Principal != "agt_2" }}
	e, _, _ := feedEnv(t, az)
	m := e.m
	m.mu.Lock()
	var d *device
	for _, x := range m.devices {
		d = x
	}
	l := &lease{id: "rdl_lent", dev: d, streams: map[uint32]*stream{}}
	m.leases[l.id] = l
	m.registerAuthorityLocked(l, &leaseAuthority{principal: "agt_2", ownerLend: true, checkedTick: m.auth.tick})
	m.mu.Unlock()
	m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agt_2"))
	eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return l.closed
	}, "owner-lend lease revoked")
	if r := az.last(); !r.OwnerLend || r.Principal != "agt_2" {
		t.Fatalf("recheck = %+v", r)
	}
}

// peer_teardown: a remote-VM lease is suspended (peer streams cut, new ones
// refused) and, when denied, the VM host's bridge is torn down.
func TestInvalidationTearsDownPeerBridge(t *testing.T) {
	r := newRemoteEnv(t)
	var deny atomic.Bool
	gate := make(chan struct{})
	az := &gatedAuthz{allow: func(int, domain.RemoteDeviceAuthzRequest) bool { return !deny.Load() }}
	r.e.m.opts.Authz = az
	r.e.m.EnableAuthorityFeed()
	r.e.m.AuthorityUp()
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	ctx := context.Background()
	l, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, Principal: "agt_1", Lessee: "agt_1", RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", l.Endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	open := c.expect(msgStreamOpen)
	sid := uint32(open["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": sid})

	az.mu.Lock()
	az.gate = gate
	az.mu.Unlock()
	r.e.m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agt_1"))
	if m := c.expect(msgStreamClose); uint32(m["stream_id"].(float64)) != sid {
		t.Fatalf("stream_close = %v", m)
	}
	_ = conn.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("peer stream not cut: %v", err)
	}
	// suspended: a new peer stream gets no stream_open and is closed
	if !r.e.m.LeaseSuspended(l.LeaseID) {
		t.Fatal("remote lease not suspended")
	}
	expectRefused(t, l.Endpoint)
	if _, _, ok := r.host.Get(l.LeaseID); !ok {
		t.Fatal("bridge torn down while only suspended")
	}
	deny.Store(true)
	az.mu.Lock()
	az.gate = nil
	az.mu.Unlock()
	close(gate)
	eventually(t, func() bool { _, _, ok := r.host.Get(l.LeaseID); return !ok }, "vm host bridge torn down")
	if !r.bridge.unbound(l.LeaseID) {
		t.Fatal("no unbind sent to the vm host")
	}
}

// secondDevice registers B beside A (registration is the full set) and
// returns B's ID.
func secondDevice(t *testing.T, c *client, idA string) string {
	t.Helper()
	for _, r := range c.register(adb("A"), adb("B")) {
		if r.ID != idA {
			return r.ID
		}
	}
	t.Fatal("no second device")
	return ""
}
