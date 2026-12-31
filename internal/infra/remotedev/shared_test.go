// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// phone answers the tunnel of a registered client: it accepts the streams of
// the current lease and echoes their data. It takes lease_updated by the rules
// at "Lease fence" in Proto's remote_device_tunnel.proto, as real clients do.
type phone struct {
	mu   sync.Mutex
	open map[uint32]bool
	max  int // most streams open at once
	// refused counts streams of a lease the fence does not accept.
	refused     int
	highest     uint64
	last        string // lease_id of the last lease taken
	current     string // the same while it has not ended
	streamsSeen int
}

func leaseGeneration(m map[string]any) uint64 {
	s, _ := m["lease_generation"].(string) // uint64 in ProtoJSON
	g, _ := strconv.ParseUint(s, 10, 64)
	return g
}

// leaseUpdated applies a lease_updated frame. p.mu is held.
func (p *phone) leaseUpdated(m map[string]any) {
	g := leaseGeneration(m)
	l, _ := m["lease"].(map[string]any)
	id, _ := l["lease_id"].(string)
	switch {
	case g < p.highest:
	case l == nil:
		p.highest, p.current = g, ""
	case g > p.highest && id != p.last:
		p.highest, p.last, p.current = g, id, id
	}
}

func startPhone(c *client) *phone {
	p := &phone{open: map[uint32]bool{}}
	go func() {
		for {
			select {
			case <-c.done:
				return
			case m := <-c.text:
				id, _ := m["stream_id"].(float64)
				switch m["type"] {
				case msgLeaseUpdated:
					p.mu.Lock()
					p.leaseUpdated(m)
					p.mu.Unlock()
				case msgStreamOpen:
					reply := msgStreamReady
					p.mu.Lock()
					p.streamsSeen++
					if m["lease_id"] != p.current || leaseGeneration(m) != p.highest {
						p.refused++
						reply = msgStreamClose
					} else {
						p.open[uint32(id)] = true
						p.max = max(p.max, len(p.open))
					}
					p.mu.Unlock()
					c.wmu.Lock()
					_ = c.ws.WriteJSON(map[string]any{"type": reply, "stream_id": uint32(id)})
					c.wmu.Unlock()
				case msgStreamClose:
					p.mu.Lock()
					delete(p.open, uint32(id))
					p.mu.Unlock()
				}
			case b := <-c.bin:
				if len(b) >= 4 && binary.BigEndian.Uint32(b) > 0 {
					c.wmu.Lock()
					_ = c.ws.WriteMessage(2, b)
					c.wmu.Unlock()
				}
			}
		}
	}()
	return p
}

func (p *phone) check(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.max != 1 || p.refused != 0 {
		t.Fatalf("%d streams open at once, %d of %d refused by the lease fence", p.max, p.refused, p.streamsSeen)
	}
}

// connect opens the endpoint id's snapshot names.
func (f *vmFleet) connect(id string) net.Conn {
	f.t.Helper()
	f.wantAttached(id)
	s, _ := readSnapshot(f.t, f.w, id)
	c, err := net.DialTimeout("tcp", s.GetEndpoints()[0].GetEndpoint(), waitFor)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	return c
}

func write(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
}

func wantRead(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	b := make([]byte, len(msg))
	_ = c.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != msg {
		t.Fatalf("read %q, %v; want %q", b, err, msg)
	}
}

func exchange(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	write(t, c, msg)
	wantRead(t, c, msg)
}

func wantClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(waitFor))
	_, err := c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); err == nil || (ok && ne.Timeout()) {
		t.Fatalf("connection still open: %v", err)
	}
}

func wantWaiting(t *testing.T, m *Manager, id string, n int) {
	t.Helper()
	eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		d := m.devices[id]
		return d != nil && len(d.waiters) == n && d.lease != nil
	}, "connections waiting for the device")
}

func holder(m *Manager, id string) string {
	d, _ := m.Get(id)
	if d.Lease == nil {
		return ""
	}
	return d.Lease.VMID
}

func TestSharedDiscoveryIdleLeadDoesNotBlockActiveWorker(t *testing.T) {
	hive := newStubHive()
	var mu sync.Mutex
	granted := false
	hive.allow = func(r domain.RemoteDeviceAuthzRequest) (bool, string) {
		mu.Lock()
		defer mu.Unlock()
		return granted && (r.Principal == "scope-lead" || r.Principal == "scope-dev") && !r.OwnerLend, "team scope"
	}
	setTeam := func(m *Manager, on bool) {
		mu.Lock()
		granted = on
		mu.Unlock()
		hive.set(m, "team:scope", on) // the event Hive sends
	}
	e, f := standingEnv(t, hive)
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	p := startPhone(c)
	setTeam(e.m, true) // no worker exists yet

	f.start("lead", "scope-lead", "flow")
	f.start("worker-1", "scope-dev", "flow")
	f.wantAttached("lead")
	f.wantAttached("worker-1")
	if h := holder(e.m, id); h != "" {
		t.Fatalf("advertising alone gave the phone to %q", h)
	}

	w1 := f.connect("worker-1")
	exchange(t, w1, "worker 1")
	if d, _ := e.m.Get(id); d.Lease == nil || d.Lease.VMID != "worker-1" || d.Lease.Lessee != "scope-dev" || !d.Lease.UntilRevoked {
		t.Fatalf("holder = %+v", d.Lease)
	}
	f.stop("worker-1")
	wantClosed(t, w1)
	eventually(t, func() bool { return holder(e.m, id) == "" }, "phone free")

	f.start("worker-2", "scope-dev", "flow")
	w2 := f.connect("worker-2")
	exchange(t, w2, "worker 2")
	f.wantAttached("lead")

	setTeam(e.m, false)
	wantClosed(t, w2)
	f.wantDetached("worker-2")
	f.wantDetached("lead")
	eventually(t, func() bool { fwds, _, _ := e.fw.snapshot(); return len(fwds) == 0 }, "firewall rules removed")
	p.check(t)
}

func TestSharedDiscoveryFIFOQueueAndRevokedWaiter(t *testing.T) {
	hive := newStubHive("dev-1", "dev-2", "dev-3", "dev-4")
	e, f := standingEnv(t, hive)
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	p := startPhone(c)
	for _, n := range []string{"1", "2", "3", "4"} {
		f.start("vm-"+n, "dev-"+n, "flow")
	}
	c1 := f.connect("vm-1")
	exchange(t, c1, "one")
	// The session is a lease of its own, with no deadline to change.
	if d, _ := e.m.Get(id); d.Lease.LeaseID == "" || e.m.LeaseActive(d.Lease.LeaseID) {
		t.Fatalf("the session shows its binding's lease ID: %+v", d.Lease)
	}
	if _, err := e.m.ExtendIf(context.Background(), ExtendRequest{DeviceID: id, TTL: time.Minute}, nil); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("extending a session: %v", err)
	}
	c2 := f.connect("vm-2")
	wantWaiting(t, e.m, id, 1)
	c3 := f.connect("vm-3")
	wantWaiting(t, e.m, id, 2)
	c4 := f.connect("vm-4")
	wantWaiting(t, e.m, id, 3)
	write(t, c3, "early") // sent before its turn, and kept
	if h := holder(e.m, id); h != "vm-1" {
		t.Fatalf("phone taken from vm-1 by %q", h)
	}

	hive.set(e.m, "dev-2", false)
	wantClosed(t, c2)
	f.wantDetached("vm-2")
	wantWaiting(t, e.m, id, 2)
	// The event names the phone, not who lost it: vm-1 keeps its session.
	exchange(t, c1, "still here")

	_ = c1.Close()
	wantRead(t, c3, "early")
	exchange(t, c3, "three")
	if h := holder(e.m, id); h != "vm-3" {
		t.Fatalf("holder = %q, want the oldest waiter vm-3", h)
	}
	_ = c3.Close()
	exchange(t, c4, "four")
	p.check(t)
}

func TestSharedDiscoveryBusyManualLeaseNotStolen(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	p := startPhone(c)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job", Principal: "scope-dev", Lessee: "scope-dev", UntilRevoked: true})
	if err != nil {
		t.Fatal(err)
	}
	mc, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Close()
	exchange(t, mc, "manual")

	f.start("vm1", "scope-dev", "flow")
	vc := f.connect("vm1")
	wantWaiting(t, e.m, id, 1)
	// The lease holds the device, not only its connection.
	_ = mc.Close()
	f.settle()
	if now, _ := e.m.ActiveLease(id); now != l.LeaseID {
		t.Fatalf("lease = %q, want the manual one", now)
	}
	wantWaiting(t, e.m, id, 1)

	if err := e.m.Unlease(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	exchange(t, vc, "vm1")
	// And a session is not taken by a manual lease either.
	if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, JobID: "job2", Principal: "scope-dev", Lessee: "scope-dev"}); err == nil {
		t.Fatal("manual lease took the phone from a live session")
	}
	_ = vc.Close()
	eventually(t, func() bool { return holder(e.m, id) == "" }, "phone free")
	exchange(t, f.connect("vm1"), "again")
	p.check(t)
}

// A VM that leases the device itself sees it once, and gets the shared
// binding back when that lease ends.
func TestSharedDiscoveryOwnLeaseReplacesBinding(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	id := e.dial("alice").register(adb("PHONE"))[0].ID
	e.m.SetVMResolver(func(context.Context, string) (VMNetwork, error) {
		return VMNetwork{ID: "vm1", IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "scope-dev", InstanceID: f.w.LiveInstance("vm1")}, nil
	})
	f.start("vm1", "scope-dev", "flow")
	f.wantAttached("vm1")
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, VMRef: "vm1", Principal: "scope-dev", Lessee: "scope-dev", UntilRevoked: true})
	if err != nil {
		t.Fatal(err)
	}
	f.settle()
	s, raw := readSnapshot(t, f.w, "vm1")
	if len(s.GetEndpoints()) != 1 || s.GetEndpoints()[0].GetLeaseId() != l.LeaseID {
		t.Fatalf("endpoints with a lease of its own: %s", raw)
	}
	if err := e.m.Unlease(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return sharedLease(e.m, id) != "" }, "shared binding back")
	f.wantAttached("vm1")
}

// A waiting connection leaves the queue when its client hangs up, its VM
// stops, the feed is lost or the device is unplugged.
func TestSharedDiscoveryWaiterLeavesQueue(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	p := startPhone(c)
	for _, vm := range []string{"vm1", "vm2", "vm3"} {
		f.start(vm, "scope-dev", "flow")
	}
	c1 := f.connect("vm1")
	exchange(t, c1, "one")

	c2 := f.connect("vm2")
	wantWaiting(t, e.m, id, 1)
	_ = c2.Close()
	wantWaiting(t, e.m, id, 0)

	c3 := f.connect("vm3")
	wantWaiting(t, e.m, id, 1)
	f.stop("vm3")
	wantClosed(t, c3)
	wantWaiting(t, e.m, id, 0)

	c2 = f.connect("vm2")
	wantWaiting(t, e.m, id, 1)
	e.m.AuthorityDown("lost")
	wantClosed(t, c1)
	wantClosed(t, c2)
	wantClosed(t, f.connect("vm2")) // refused while it can't be verified
	e.m.AuthorityUp()
	eventually(t, func() bool {
		m := e.m
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, l := range m.leases {
			if l.authority.suspended {
				return false
			}
		}
		return true
	}, "bindings rechecked")

	c1 = f.connect("vm1")
	exchange(t, c1, "one again")
	c2 = f.connect("vm2")
	wantWaiting(t, e.m, id, 1)
	p.check(t)
	_ = c.ws.Close() // unplugged
	wantClosed(t, c1)
	wantClosed(t, c2)
	f.wantDetached("vm1")
	f.wantDetached("vm2")
}

// Many VMs hammering one phone never overlap, and none is lost.
func TestSharedDiscoveryConcurrentSessionsSerialize(t *testing.T) {
	e, f := standingEnv(t, newStubHive("scope-dev"))
	c := e.dial("alice")
	id := c.register(adb("PHONE"))[0].ID
	p := startPhone(c)
	vms := []string{"vm1", "vm2", "vm3", "vm4"}
	eps := map[string]string{}
	for _, vm := range vms {
		f.start(vm, "scope-dev", "flow")
		f.wantAttached(vm)
		s, _ := readSnapshot(t, f.w, vm)
		eps[vm] = s.GetEndpoints()[0].GetEndpoint()
	}
	var wg sync.WaitGroup
	for _, vm := range vms {
		wg.Go(func() {
			for range 10 {
				conn, err := net.Dial("tcp", eps[vm])
				if err != nil {
					t.Error(err)
					return
				}
				b := make([]byte, len(vm))
				_ = conn.SetDeadline(time.Now().Add(4 * waitFor))
				_, werr := conn.Write([]byte(vm))
				_, rerr := io.ReadFull(conn, b)
				_ = conn.Close()
				if werr != nil || rerr != nil || string(b) != vm {
					t.Errorf("%s: %v %v %q", vm, werr, rerr, b)
					return
				}
			}
		})
	}
	wg.Wait()
	eventually(t, func() bool { return holder(e.m, id) == "" }, "phone free")
	p.check(t)
}
