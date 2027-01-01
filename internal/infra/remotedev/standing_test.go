// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// stubHive holds standing grants: principals that may use alice's devices.
type stubHive struct {
	fakeAuthz
	gmu    sync.Mutex
	grants map[string]bool
}

func newStubHive(granted ...string) *stubHive {
	h := &stubHive{grants: map[string]bool{}}
	for _, g := range granted {
		h.grants[g] = true
	}
	h.allow = func(r domain.RemoteDeviceAuthzRequest) (bool, string) {
		h.gmu.Lock()
		defer h.gmu.Unlock()
		// As Hive does, an owner may always use its own device: a check for
		// the VM's owner would be allowed.
		return h.grants[r.Principal] || r.Principal == r.Owner, "stub"
	}
	return h
}

// set changes a grant and emits the invalidation Hive sends for it.
func (h *stubHive) set(m *Manager, principal string, granted bool) {
	h.gmu.Lock()
	h.grants[principal] = granted
	h.gmu.Unlock()
	m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e1", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_DEVICE_GRANT, Owner: "alice", DeviceKind: "adb"})
}

// vmFleet plays the VM service: its records, and the calls it makes around
// a run.
type vmFleet struct {
	t  *testing.T
	m  *Manager
	w  *EndpointWriter
	mu sync.Mutex
	n  int
	vm map[string]*domain.VM
	// passes counts the listings of the reconciler.
	passes int
}

func newFleet(t *testing.T, m *Manager) *vmFleet {
	f := &vmFleet{t: t, m: m, w: newTestEndpointWriter(t), vm: map[string]*domain.VM{}}
	m.SetEndpointWriter(f.w)
	m.StartStandingGrants(f.list)
	return f
}

func (f *vmFleet) list(context.Context) ([]*domain.VM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.passes++
	var out []*domain.VM
	for _, vm := range f.vm {
		c := *vm
		out = append(out, &c)
	}
	return out, nil
}

func (f *vmFleet) start(id, runsAs, owner string) string {
	f.t.Helper()
	f.mu.Lock()
	f.n++
	at := time.UnixMilli(int64(1_000_000 + f.n*1000)).UTC()
	f.mu.Unlock()
	inst := VMInstanceID(id, at)
	if _, err := f.w.Prepare(id, inst); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.vm[id] = &domain.VM{ID: id, State: domain.VMStateRunning, StartedAt: &at, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: runsAs, Owner: owner}
	f.mu.Unlock()
	f.m.WakeStandingGrants()
	return inst
}

// stop releases the devices before the record says the VM stopped, as the
// VM service does.
func (f *vmFleet) stop(id string) {
	f.m.ReleaseVM(context.Background(), id)
	f.w.Remove(id)
	f.mu.Lock()
	f.vm[id].State = domain.VMStateStopped
	f.mu.Unlock()
}

func (f *vmFleet) endpoints(id string) int {
	s, _ := readSnapshot(f.t, f.w, id)
	return len(s.GetEndpoints())
}

func (f *vmFleet) wantAttached(id string) {
	f.t.Helper()
	eventually(f.t, func() bool { return f.endpoints(id) == 1 }, "device in endpoints.json of "+id)
	s, raw := readSnapshot(f.t, f.w, id)
	if ep := s.GetEndpoints()[0]; !ep.GetUntilRevoked() || ep.GetExpiresAt() != "" {
		f.t.Fatalf("endpoint has a deadline: %s", raw)
	}
}

func (f *vmFleet) wantDetached(id string) {
	f.t.Helper()
	eventually(f.t, func() bool { return f.endpoints(id) == 0 }, "device gone from endpoints.json of "+id)
}

// settle waits for two more passes to begin: the first of them is then
// complete, so what it did not do is final.
func (f *vmFleet) settle() {
	f.t.Helper()
	for range 2 {
		f.mu.Lock()
		n := f.passes
		f.mu.Unlock()
		f.m.WakeStandingGrants()
		eventually(f.t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.passes > n }, "a reconcile")
	}
}

// attachedVMs names the VMs device id is advertised or leased to.
func attachedVMs(m *Manager, id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.devices[id]
	if d == nil {
		return ""
	}
	var vms []string
	for _, l := range d.leasesLocked() {
		vms = append(vms, l.vmID+l.jobID)
	}
	sort.Strings(vms)
	return strings.Join(vms, ",")
}

// sharedLease is the ID of the only shared binding of device id.
func sharedLease(m *Manager, id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.devices[id]; d != nil && len(d.shared) == 1 {
		return d.shared[0].id
	}
	return ""
}

func standingEnv(t *testing.T, hive *stubHive) (*testEnv, *vmFleet) {
	e := newEnv(t, func(o *Options) { o.Authz = hive })
	e.m.EnableAuthorityFeed()
	e.m.AuthorityUp()
	return e, newFleet(t, e.m)
}

func TestStandingGrantAutoAttachEphemeralWorkerLifecycle(t *testing.T) {
	hive := newStubHive("scope-dev")
	e, f := standingEnv(t, hive)
	id := e.dial("alice").register(adb("PHONE"))[0].ID

	f.start("worker-1", "scope-dev", "flow")
	f.wantAttached("worker-1")
	// Advertised, not held: nobody is connected.
	if d, _ := e.m.Get(id); d.Lease != nil || attachedVMs(e.m, id) != "worker-1" {
		t.Fatalf("lease = %+v, attached to %q", d.Lease, attachedVMs(e.m, id))
	}
	if fwds, _, _ := e.fw.snapshot(); len(fwds) != 1 {
		t.Fatalf("firewall rules: %v", fwds)
	}

	f.stop("worker-1")
	f.settle()
	if vm := attachedVMs(e.m, id); vm != "" {
		t.Fatalf("phone still leased to %q after the worker stopped", vm)
	}
	f.start("worker-2", "scope-dev", "flow")
	f.wantAttached("worker-2")

	hive.set(e.m, "scope-dev", false)
	f.wantDetached("worker-2")
	f.settle()
	if vm := attachedVMs(e.m, id); vm != "" {
		t.Fatalf("revoked phone leased to %q", vm)
	}
	eventually(t, func() bool { fwds, _, _ := e.fw.snapshot(); return len(fwds) == 0 }, "firewall rules removed")
}

func TestStandingGrantAutoAttachPlugInAfterStartAndReplug(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	f.start("vm1", "scope-dev", "flow")
	f.settle()
	if n := f.endpoints("vm1"); n != 0 {
		t.Fatalf("%d endpoints without a device", n)
	}
	c := e.dial("alice")
	c.register(adb("PHONE"))
	f.wantAttached("vm1")
	c.register() // unplugged
	f.wantDetached("vm1")
	c.register(adb("PHONE"))
	f.wantAttached("vm1")
	// The whole client going away is an unplug too.
	_ = c.ws.Close()
	f.wantDetached("vm1")
	e.dial("alice").register(adb("PHONE"))
	f.wantAttached("vm1")
}

func TestStandingGrantAutoAttachGrantAddedWhileRunning(t *testing.T) {
	hive := newStubHive()
	e, f := standingEnv(t, hive)
	id := e.dial("alice").register(adb("PHONE"))[0].ID
	f.start("vm1", "scope-dev", "flow")
	f.settle()
	if vm := attachedVMs(e.m, id); vm != "" {
		t.Fatalf("leased to %q without a grant", vm)
	}
	hive.set(e.m, "scope-dev", true)
	f.wantAttached("vm1")
}

func TestStandingGrantAutoAttachRespectsBusyAndRunsAsOnly(t *testing.T) {
	t.Run("a lease granted by hand is not stolen", func(t *testing.T) {
		e, f := standingEnv(t, newStubHive("scope-dev"))
		f.start("vm-a", "", "flow")
		e.m.SetVMResolver(vmResolver("vm-a", ""))
		c := e.dial("alice")
		id := c.register(adb("PHONE"))[0].ID
		if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, VMRef: "vm-a", Principal: "scope-dev", Lessee: "scope-dev"}); err != nil {
			t.Fatal(err)
		}
		f.start("vm-b", "scope-dev", "flow")
		f.settle()
		if d, _ := e.m.Get(id); d.Lease == nil || d.Lease.VMID != "vm-a" {
			t.Fatalf("lease = %+v", d.Lease)
		}
	})
	t.Run("runs_as only", func(t *testing.T) {
		hive := newStubHive()
		e, f := standingEnv(t, hive)
		id := e.dial("alice").register(adb("PHONE"))[0].ID
		f.start("vm-owner", "", "alice")           // the device's owner owns it
		f.start("vm-denied", "scope-dev", "alice") // no grant
		f.settle()
		if vm := attachedVMs(e.m, id); vm != "" {
			t.Fatalf("leased to %q", vm)
		}
		for _, r := range hive.requests() {
			if r.OwnerLend || r.Principal != "scope-dev" {
				t.Fatalf("authorizer asked %+v", r)
			}
		}
		if len(hive.requests()) == 0 {
			t.Fatal("scope-dev was never checked")
		}
	})
	t.Run("no external authorizer", func(t *testing.T) {
		e := newEnv(t, nil)
		f := newFleet(t, e.m)
		id := e.dial("alice").register(adb("PHONE"))[0].ID
		f.start("vm1", "scope-dev", "alice")
		e.m.reconcileStanding(context.Background()) // no worker runs
		if vm := attachedVMs(e.m, id); vm != "" {
			t.Fatalf("leased to %q", vm)
		}
	})
	t.Run("feed down", func(t *testing.T) {
		hive := newStubHive("scope-dev")
		e, f := standingEnv(t, hive)
		e.m.AuthorityDown("lost")
		id := e.dial("alice").register(adb("PHONE"))[0].ID
		f.start("vm1", "scope-dev", "flow")
		time.Sleep(50 * time.Millisecond)
		if vm := attachedVMs(e.m, id); vm != "" || len(hive.requests()) != 0 {
			t.Fatalf("leased to %q with the feed down", vm)
		}
		e.m.AuthorityUp()
		f.wantAttached("vm1")
	})
}

// A run being stopped gets nothing, though its record still says it runs.
func TestStandingGrantNotReattachedToStoppingRun(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	id := e.dial("alice").register(adb("PHONE"))[0].ID
	f.start("vm1", "scope-dev", "flow")
	f.wantAttached("vm1")
	e.m.ReleaseVM(context.Background(), "vm1")
	f.settle()
	if vm := attachedVMs(e.m, id); vm != "" {
		t.Fatalf("reattached to %q while it stops", vm)
	}
	// Its next run is another one.
	f.start("vm1", "scope-dev", "flow")
	f.wantAttached("vm1")
}

// bridgeAttacher is node B's view of node A's devices, with real bridges in
// B's BridgeHost and A's request_id ledger.
type bridgeAttacher struct {
	*peerAttacher
	host   *BridgeHost
	ledger *AttachLedger
	gen    uint64
	stale  atomic.Bool // the view shows every device as free
	// noBridge fails the next attach: it is committed, but no bridge is here.
	noBridge atomic.Bool
}

func (p *bridgeAttacher) Candidates(context.Context, domain.RemoteDeviceSelector) ([]CrossNodeCandidate, error) {
	var out []CrossNodeCandidate
	for _, d := range p.a.List() {
		out = append(out, CrossNodeCandidate{NodeID: p.node, DeviceID: d.ID, Kind: d.Kind, Serial: d.Serial, Owner: d.Owner, Leased: d.Lease != nil && !p.stale.Load(), SessionOnly: d.SessionOnly})
	}
	return out, nil
}

// SessionGrants reads A's list, as the query between nodes does.
func (p *bridgeAttacher) SessionGrants(_ context.Context, c CrossNodeCandidate, _ string) (domain.SessionDeviceGrants, error) {
	_, g, err := p.a.SessionGrants(c.DeviceID, nil)
	return g, err
}

func (p *bridgeAttacher) Lease(ctx context.Context, c CrossNodeCandidate, req CrossNodeLeaseRequest) (CrossNodeLease, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.gen++
	gen := p.gen
	p.mu.Unlock()
	if p.noBridge.CompareAndSwap(true, false) {
		return CrossNodeLease{}, ErrBridgeLeaseNotFound
	}
	if _, _, err := p.ledger.BeginDuration(req.RequestID, AttachBinding{DeviceID: c.DeviceID}, time.Time{}, true); err != nil {
		return CrossNodeLease{}, err
	}
	l, err := p.a.Lease(ctx, LeaseRequest{DeviceID: c.DeviceID, JobID: "vm:" + req.VMID, Principal: req.Principal, Lessee: req.Principal, UntilRevoked: req.UntilRevoked, Shared: req.StandingGrant})
	if err != nil {
		p.ledger.Cancel(req.RequestID)
		return CrossNodeLease{}, err
	}
	ep, err := p.host.Create(ctx, BridgeSpec{LeaseID: l.LeaseID, Generation: gen, DeviceID: c.DeviceID, DeviceNodeID: p.node,
		VMID: req.VMID, VMInstanceID: req.VMInstanceID, BridgeToken: "tok", UntilRevoked: true, DeviceKind: c.Kind, Shared: req.StandingGrant}, "")
	if err != nil {
		p.ledger.Cancel(req.RequestID)
		return CrossNodeLease{}, err
	}
	p.ledger.Commit(req.RequestID, l.LeaseID, gen, ep)
	p.host.MarkAttachCommitted(l.LeaseID, gen)
	return CrossNodeLease{Endpoint: ep, LeaseID: l.LeaseID, Release: func(_ context.Context, reason string) {
		p.host.EndLease(l.LeaseID, reason)
	}, Live: func() bool { _, _, ok := p.host.Get(l.LeaseID); return ok }}, nil
}

// crossFleet is a fleet on node B that sees node A's devices through at.
func crossFleet(t *testing.T, authz domain.RemoteDeviceAuthzChecker) (a, b *testEnv, f *vmFleet, at *bridgeAttacher) {
	t.Helper()
	a = newEnv(t, func(o *Options) { o.Authz = authz })
	b = newEnv(t, func(o *Options) { o.Authz = authz })
	f = newFleet(t, b.m)
	at = &bridgeAttacher{peerAttacher: newPeerAttacher(t, a.m), ledger: NewAttachLedger(nil)}
	host, err := NewBridgeHost(BridgeHostOptions{
		LiveVM: func(_ context.Context, id string) (BridgeVM, error) {
			return BridgeVM{ID: id, InstanceID: f.w.LiveInstance(id), IP: "127.0.0.1", Gateway: "127.0.0.1"}, nil
		},
		Confirm: func(context.Context, BridgeSpec) (bool, time.Time, error) { return true, time.Time{}, nil },
		NotifyEnded: func(_ context.Context, s BridgeSpec, _ string) {
			at.ledger.EndLease(s.LeaseID)
			endShared(a.m, s.LeaseID)
			b.m.WakeStandingGrants() // the replicated view changed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	at.host = host
	host.SetEndpointWriter(f.w)
	host.OnBridgeEnded(b.m.CrossLeaseEnded)
	b.m.SetVMReleaseHook(host.ReleaseVM)
	b.m.SetCrossNodeAttacher(at)
	return a, b, f, at
}

func TestStandingGrantAutoAttachCrossNode(t *testing.T) {
	hive := newStubHive("scope-dev")
	a, b, f, at := crossFleet(t, hive)
	host := at.host

	inst := f.start("vm-b", "scope-dev", "flow")
	id := a.dial("alice").register(adb("PHONE"))[0].ID
	b.m.WakeStandingGrants()
	f.wantAttached("vm-b")
	at.mu.Lock()
	req := at.requests[0]
	at.mu.Unlock()
	key := standingKey{"vm-b", inst, id}
	if req.Principal != "scope-dev" || !req.UntilRevoked || !req.StandingGrant || req.TTL != 0 || req.VMID != "vm-b" || req.VMInstanceID != inst ||
		req.BindIP != "127.0.0.1" || req.ClientIP != "127.0.0.1" || req.RequestID != standingRequestID(key, 0) {
		t.Fatalf("request = %+v", req)
	}
	// Holding it already, B asks for nothing, though the view is behind.
	at.stale.Store(true)
	f.settle()
	at.mu.Lock()
	n := len(at.requests)
	at.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d requests for one attachment", n)
	}

	// The device node ends it (revoked, unplugged) and it comes back within
	// the run: its first request_id is spent, the next is used.
	lease := sharedLease(a.m, id)
	spec, _, _ := host.Get(lease)
	at.ledger.EndLease(lease)
	endShared(a.m, lease)
	if err := host.Delete(context.Background(), lease, spec.Generation, "vm-b", inst, "node-a", "revoked"); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { now := sharedLease(a.m, id); return now != "" && now != lease }, "reattached")
	f.wantAttached("vm-b")
	at.mu.Lock()
	last := at.requests[len(at.requests)-1]
	at.mu.Unlock()
	if last.RequestID != standingRequestID(key, 1) {
		t.Fatalf("request_id after a spent one = %s", last.RequestID)
	}

	f.stop("vm-b")
	eventually(t, func() bool { return attachedVMs(a.m, id) == "" }, "A's lease released")
	if host.Active() != 0 || len(b.m.crossWhere(func(*crossLease) bool { return true })) != 0 {
		t.Fatal("bridge or cross lease left after ReleaseVM")
	}

	// Leased on A to somebody else: advertised here, and not stolen.
	other, err := a.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job", Principal: "scope-dev", Lessee: "scope-dev", UntilRevoked: true})
	if err != nil {
		t.Fatal(err)
	}
	f.start("vm-c", "scope-dev", "flow")
	f.wantAttached("vm-c")
	if now, _ := a.m.ActiveLease(id); now != other.LeaseID {
		t.Fatal("busy device stolen across nodes")
	}

	// This node lost its bridge (it restarted) but A kept the lease: the
	// spent request_id is skipped and the attach made anew.
	at.noBridge.Store(true)
	f.start("vm-d", "scope-dev", "flow")
	f.wantAttached("vm-d")
	at.mu.Lock()
	last = at.requests[len(at.requests)-1]
	at.mu.Unlock()
	if last.RequestID != standingRequestID(standingKey{"vm-d", last.VMInstanceID, id}, 1) {
		t.Fatalf("request_id after a lost bridge = %s", last.RequestID)
	}
}

// endShared ends lease id on its device's node.
func endShared(m *Manager, id string) {
	for _, l := range m.leasesWhere(func(l *lease) bool { return l.id == id }) {
		m.release(l, "ended")
	}
}

// A failure is retried after its backoff, not at once and not forever idle.
func TestStandingGrantFailedAttachBacksOff(t *testing.T) {
	old := standingBackoff
	standingBackoff = func(int) time.Duration { return 100 * time.Millisecond }
	hive := newStubHive("scope-dev")
	var mu sync.Mutex
	tries, fail := 0, true
	e := newEnv(t, func(o *Options) {
		o.Authz = hive
		o.Listen = func(network, addr string) (net.Listener, error) {
			mu.Lock()
			defer mu.Unlock()
			if tries++; fail {
				return nil, net.ErrClosed
			}
			return net.Listen(network, addr)
		}
	})
	t.Cleanup(func() { e.m.Close(); standingBackoff = old })
	f := newFleet(t, e.m)
	e.dial("alice").register(adb("PHONE"))
	f.start("vm1", "scope-dev", "flow")
	eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return tries > 0 }, "first try")
	mu.Lock()
	first := tries
	mu.Unlock()
	for range 5 {
		e.m.WakeStandingGrants()
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if tries > 2*first {
		t.Errorf("%d tries while backing off (first pass: %d)", tries, first)
	}
	fail = false
	mu.Unlock()
	f.wantAttached("vm1")
}
