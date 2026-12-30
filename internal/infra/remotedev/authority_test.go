// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// gatedAuthz answers with allow; while gate is set, each check waits on it.
type gatedAuthz struct {
	mu    sync.Mutex
	reqs  []domain.RemoteDeviceAuthzRequest
	allow func(n int, r domain.RemoteDeviceAuthzRequest) bool
	gate  chan struct{}
	inFl  chan struct{}
}

func (a *gatedAuthz) CheckDeviceUse(_ context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.mu.Lock()
	a.reqs = append(a.reqs, r)
	n := len(a.reqs)
	gate, inFl := a.gate, a.inFl
	allow := a.allow
	a.mu.Unlock()
	if gate != nil {
		if inFl != nil {
			inFl <- struct{}{}
		}
		<-gate
	}
	if allow(n, r) {
		return true, "granted_agent", nil
	}
	return false, "not_granted", nil
}

func (a *gatedAuthz) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.reqs)
}

func (a *gatedAuthz) last() domain.RemoteDeviceAuthzRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reqs[len(a.reqs)-1]
}

var allowAll = func(int, domain.RemoteDeviceAuthzRequest) bool { return true }

func feedEnv(t *testing.T, az *gatedAuthz) (*testEnv, *client, string) {
	t.Helper()
	e := newEnv(t, func(o *Options) { o.Authz = az })
	e.m.EnableAuthorityFeed()
	e.m.AuthorityUp()
	c := e.dial("alice")
	reg := c.register(adb("A"))
	return e, c, reg[0].ID
}

func agentEvent(kind hivev1.AuthzInvalidationKind, agent string) *hivev1.AuthzInvalidationEvent {
	return &hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 1, Kind: kind, AgentId: agent}
}

// openStream dials the lease and waits for the device side's stream_open.
func openStream(t *testing.T, c *client, endpoint string) (net.Conn, uint32) {
	t.Helper()
	tcp, err := net.Dial("tcp", endpoint)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	open := c.expect(msgStreamOpen)
	id := uint32(open["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	return tcp, id
}

func expectRefused(t *testing.T, endpoint string) {
	t.Helper()
	conn, err := net.Dial("tcp", endpoint)
	if err != nil {
		return // listener gone: refused too
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("connection not refused: %v", err)
	}
}

func TestInvalidationRevokesLeaseAndCutsStream(t *testing.T) {
	for _, ev := range []*hivev1.AuthzInvalidationEvent{
		agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agent-1"),
		agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP, ""),
		{Epoch: "e1", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_DEVICE_GRANT, Owner: "alice", DeviceKind: "adb", DeviceSerial: "A"},
		{Epoch: "e1", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_POLICY},
	} {
		t.Run(ev.GetKind().String(), func(t *testing.T) {
			var denied atomic.Bool
			az := &gatedAuthz{allow: func(int, domain.RemoteDeviceAuthzRequest) bool { return !denied.Load() }}
			e, c, id := feedEnv(t, az)
			l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
			if err != nil {
				t.Fatalf("lease: %v", err)
			}
			tcp, sid := openStream(t, c, l.Endpoint)
			denied.Store(true)
			e.m.Invalidate(ev)
			if m := c.expect(msgStreamClose); uint32(m["stream_id"].(float64)) != sid {
				t.Fatalf("stream_close = %v", m)
			}
			_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
			if _, err := tcp.Read(make([]byte, 1)); err == nil || isTimeout(err) {
				t.Fatalf("tcp not cut: %v", err)
			}
			eventually(t, func() bool { d, _ := e.m.Get(id); return d.Lease == nil }, "lease revoked")
			if r := az.last(); r.Principal != "agent-1" || r.OwnerLend {
				t.Fatalf("recheck = %+v", r)
			}
			expectRefused(t, l.Endpoint)
			// A later grant needs a new lease, with a new generation.
			denied.Store(false)
			l2, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
			if err != nil || l2.LeaseID == l.LeaseID {
				t.Fatalf("new lease %+v: %v", l2, err)
			}
			_, gen2 := e.m.ActiveLease(id)
			if err := e.m.UnleaseFenced(context.Background(), id, l.LeaseID, gen2, func(string, string) bool { return true }); err == nil {
				t.Fatal("revoked lease id accepted")
			}
			if err := e.m.UnleaseFenced(context.Background(), id, l2.LeaseID, gen2-1, func(string, string) bool { return true }); err == nil {
				t.Fatal("stale generation accepted")
			}
		})
	}
}

func TestInvalidationForOtherLeaseKeepsTraffic(t *testing.T) {
	az := &gatedAuthz{allow: allowAll}
	e, c, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	openStream(t, c, l.Endpoint)
	n := az.count()
	e.m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agent-2"))
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 2, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_DEVICE_GRANT, DeviceSerial: "other"})
	if e.m.LeaseSuspended(l.LeaseID) || az.count() != n {
		t.Fatalf("unrelated event suspended or rechecked the lease")
	}
}

func TestFeedLossSuspendsTrafficAndOpensUntilRecheck(t *testing.T) {
	az := &gatedAuthz{allow: allowAll}
	e, c, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	_, sid := openStream(t, c, l.Endpoint)
	e.m.AuthorityDown("test: feed lost")
	if m := c.expect(msgStreamClose); uint32(m["stream_id"].(float64)) != sid {
		t.Fatalf("stream_close = %v", m)
	}
	if !e.m.LeaseSuspended(l.LeaseID) {
		t.Fatal("lease not suspended")
	}
	expectRefused(t, l.Endpoint)
	if d, _ := e.m.Get(id); d.Lease == nil {
		t.Fatal("suspension ended the lease")
	}
	e.m.AuthorityUp()
	eventually(t, func() bool { return !e.m.LeaseSuspended(l.LeaseID) }, "lease resumed")
	openStream(t, c, l.Endpoint)
}

func TestEventDuringRecheckVoidsAnswer(t *testing.T) {
	// The first recheck is held; meanwhile a revoke arrives. Its allowing
	// answer is void, and the second check denies.
	gate := make(chan struct{})
	inFl := make(chan struct{}, 4)
	az := &gatedAuthz{allow: func(n int, _ domain.RemoteDeviceAuthzRequest) bool { return n <= 2 }}
	e, _, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	az.mu.Lock()
	az.gate, az.inFl = gate, inFl
	az.mu.Unlock()
	e.m.AuthorityDown("test")
	e.m.AuthorityUp()
	<-inFl // check 2 is out (allows)
	e.m.Invalidate(agentEvent(hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS, "agent-1"))
	close(gate)
	eventually(t, func() bool { d, _ := e.m.Get(id); return d.Lease == nil }, "voided answer not used; lease revoked")
	if az.count() < 3 {
		t.Fatalf("checks = %d", az.count())
	}
	_ = l
}

func TestLeaseGrantedWhileFeedDownStartsSuspended(t *testing.T) {
	az := &gatedAuthz{allow: allowAll}
	e := newEnv(t, func(o *Options) { o.Authz = az })
	e.m.EnableAuthorityFeed() // startup: not connected yet
	c := e.dial("alice")
	id := c.register(adb("A"))[0].ID
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !e.m.LeaseSuspended(l.LeaseID) {
		t.Fatal("lease granted without the feed is not suspended")
	}
	expectRefused(t, l.Endpoint)
	// Startup reconciliation: the first connect rechecks it.
	e.m.AuthorityUp()
	eventually(t, func() bool { return !e.m.LeaseSuspended(l.LeaseID) }, "lease resumed after first connect")
	openStream(t, c, l.Endpoint)
}

func TestOwnerSelfUseNotAuthorityBound(t *testing.T) {
	az := &gatedAuthz{allow: func(int, domain.RemoteDeviceAuthzRequest) bool { return false }}
	e, c, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, OwnerLend: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	e.m.AuthorityDown("test")
	if e.m.LeaseSuspended(l.LeaseID) {
		t.Fatal("owner self-use lease suspended")
	}
	openStream(t, c, l.Endpoint)
}

func TestOwnerLendRecheckKeepsMode(t *testing.T) {
	az := &gatedAuthz{allow: allowAll}
	e, _, _ := feedEnv(t, az)
	m := e.m
	// A registered owner-lend lease is rechecked as an owner-lend.
	m.mu.Lock()
	var d *device
	for _, x := range m.devices {
		d = x
	}
	l := &lease{id: "rdl_x", dev: d, streams: map[uint32]*stream{}}
	m.leases[l.id] = l
	m.registerAuthorityLocked(l, &leaseAuthority{principal: "agent-9", ownerLend: true, checkedTick: m.auth.tick})
	m.mu.Unlock()
	m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e", Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_GAP})
	eventually(t, func() bool { return !m.LeaseSuspended(l.id) }, "owner-lend lease rechecked")
	if r := az.last(); !r.OwnerLend || r.Principal != "agent-9" {
		t.Fatalf("recheck = %+v", r)
	}
	m.mu.Lock()
	delete(m.leases, l.id)
	m.mu.Unlock()
}
