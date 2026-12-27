// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// peerAttacher is node B's view of node A: candidates come from A's devices
// (standing in for the replicated ownership), and a lease is granted by A's
// own Manager, so A runs CheckDeviceUse for the forwarded principal. The
// endpoint is a loopback relay on B to A's lease listener, standing in for
// the cross-node bridge.
type peerAttacher struct {
	t    *testing.T
	a    *Manager
	node string

	mu         sync.Mutex
	principals []string
	requests   []CrossNodeLeaseRequest
	released   []string
	relays     map[string]net.Listener
}

func newPeerAttacher(t *testing.T, a *Manager) *peerAttacher {
	return &peerAttacher{t: t, a: a, node: "node-a", relays: map[string]net.Listener{}}
}

func (p *peerAttacher) Candidates(_ context.Context, sel domain.RemoteDeviceSelector) ([]CrossNodeCandidate, error) {
	var out []CrossNodeCandidate
	for _, d := range p.a.List() {
		if d.Kind != sel.Kind || (sel.Owner != "" && d.Owner != sel.Owner) || (sel.Serial != "" && d.Serial != sel.Serial) {
			continue
		}
		out = append(out, CrossNodeCandidate{NodeID: p.node, DeviceID: d.ID, Kind: d.Kind, Serial: d.Serial, Owner: d.Owner, Leased: d.Lease != nil})
	}
	return out, nil
}

func (p *peerAttacher) Lease(ctx context.Context, c CrossNodeCandidate, req CrossNodeLeaseRequest) (CrossNodeLease, error) {
	p.mu.Lock()
	p.principals = append(p.principals, req.Principal)
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	job := req.JobID
	if job == "" {
		job = "vm:" + req.VMID
	}
	l, err := p.a.Lease(ctx, LeaseRequest{DeviceID: c.DeviceID, JobID: job, Principal: req.Principal, Lessee: req.Principal, TTL: time.Minute})
	if err != nil {
		return CrossNodeLease{}, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return CrossNodeLease{}, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				up, err := net.Dial("tcp", l.Endpoint)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}()
		}
	}()
	p.mu.Lock()
	p.relays[l.LeaseID] = ln
	p.mu.Unlock()
	var once sync.Once
	return CrossNodeLease{Endpoint: ln.Addr().String(), Release: func(ctx context.Context, reason string) {
		once.Do(func() {
			_ = ln.Close()
			_ = p.a.UnleaseIf(ctx, c.DeviceID, nil)
			p.mu.Lock()
			p.released = append(p.released, l.LeaseID)
			p.mu.Unlock()
		})
	}}, nil
}

func (p *peerAttacher) releasedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.released)
}

func leasedOn(m *Manager) int {
	n := 0
	for _, d := range m.List() {
		if d.Lease != nil {
			n++
		}
	}
	return n
}

type crossEnv struct {
	a, b *testEnv
	pa   *peerAttacher
	ca   *client
	az   *fakeAuthz
}

func newCrossEnv(t *testing.T, allow func(domain.RemoteDeviceAuthzRequest) (bool, string)) *crossEnv {
	if allow == nil {
		allow = func(domain.RemoteDeviceAuthzRequest) (bool, string) { return true, "" }
	}
	az := &fakeAuthz{allow: allow}
	a := newEnv(t, func(o *Options) { o.Authz = az })
	b := newEnv(t, nil)
	pa := newPeerAttacher(t, a.m)
	b.m.SetCrossNodeAttacher(pa)
	return &crossEnv{a: a, b: b, pa: pa, ca: a.dial("alice"), az: az}
}

func TestCrossNodeAttachJobGrantedCarriesTrafficAndReleases(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	ctx := context.Background()
	env, err := e.b.m.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	ep := env["NEXUS_DEVICE_ADB"]
	if ep == "" {
		t.Fatalf("env: %v", env)
	}
	if got := e.b.m.EnvForJob("j1"); got["NEXUS_DEVICE_ADB"] != ep {
		t.Fatalf("EnvForJob = %v, want %s", got, ep)
	}
	if leasedOn(e.a.m) != 1 {
		t.Fatal("device not leased on its owner node")
	}
	if reqs := e.az.requests(); len(reqs) != 1 || reqs[0].Principal != "agent-1" || reqs[0].Owner != "alice" {
		t.Fatalf("owner node authz = %+v", reqs)
	}

	// Traffic through B's endpoint reaches the device client on A.
	conn, err := net.Dial("tcp", ep)
	if err != nil {
		t.Fatalf("dial endpoint: %v", err)
	}
	defer conn.Close()
	open := e.ca.expect(msgStreamOpen)
	sid := uint32(open["stream_id"].(float64))
	e.ca.send(map[string]any{"type": msgStreamReady, "stream_id": sid})
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-e.ca.bin:
		if string(data[4:]) != "ping" {
			t.Fatalf("device got %q", data[4:])
		}
	case <-time.After(waitFor):
		t.Fatal("no traffic reached the device")
	}

	e.b.m.ReleaseJob(ctx, "j1")
	if e.pa.releasedCount() != 1 {
		t.Fatal("cross-node lease not released on job end")
	}
	eventually(t, func() bool { return leasedOn(e.a.m) == 0 }, "owner node lease released")
	if got := e.b.m.EnvForJob("j1"); got != nil {
		t.Fatalf("EnvForJob after release = %v", got)
	}
	e.b.m.ReleaseJob(ctx, "j1") // idempotent
	if e.pa.releasedCount() != 1 {
		t.Fatal("released twice")
	}
}

func TestCrossNodeAttachVMReleasesOnStop(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	ctx := context.Background()
	env, err := e.b.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm1", VMInstanceID: "i1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}, BindIP: "127.0.0.1", ClientIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if got := e.b.m.EnvForVM("vm1"); got["NEXUS_DEVICE_ADB"] == "" || got["NEXUS_DEVICE_ADB"] != env["NEXUS_DEVICE_ADB"] {
		t.Fatalf("EnvForVM = %v, attach env %v", got, env)
	}
	// A VM create that fails after attach, or a VM stop/delete, ends in ReleaseVM.
	e.b.m.ReleaseVM(ctx, "vm1")
	if e.pa.releasedCount() != 1 {
		t.Fatal("cross-node lease not released on VM release")
	}
	eventually(t, func() bool { return leasedOn(e.a.m) == 0 }, "owner node lease released")
}

func TestCrossNodeAttachDenied(t *testing.T) {
	e := newCrossEnv(t, func(domain.RemoteDeviceAuthzRequest) (bool, string) { return false, "not yours" })
	e.ca.register(adb("A"))
	_, err := e.b.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}})
	var d *domain.RemoteDeviceDeniedError
	if !errors.As(err, &d) || !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("attach = %v, want denied", err)
	}
	if leasedOn(e.a.m) != 0 {
		t.Fatal("denied device leased")
	}
}

func TestCrossNodeAttachBusy(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	id := e.a.m.List()[0].ID
	if _, err := e.a.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "someone", TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	_, err := e.b.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}})
	if !errors.Is(err, domain.ErrRemoteDeviceLeased) {
		t.Fatalf("attach = %v, want leased", err)
	}
}

func TestCrossNodeAttachNotFound(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	_, err := e.b.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Serial: "nope"}}})
	if !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("attach = %v, want not found", err)
	}
}

// A local device that is taken does not hide a free one on another node, and
// a busy local match with nothing elsewhere stays 409.
func TestCrossNodeAttachLocalBusyFallsBack(t *testing.T) {
	e := newCrossEnv(t, nil)
	cb := e.b.dial("alice")
	cb.register(adb("B"))
	ctx := context.Background()
	if _, err := e.b.m.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "j0", AttemptID: "a0", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}}); err != nil {
		t.Fatal(err)
	}
	_, err := e.b.m.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}})
	if !errors.Is(err, domain.ErrRemoteDeviceLeased) {
		t.Fatalf("attach with nothing elsewhere = %v, want leased", err)
	}
	e.ca.register(adb("A"))
	if _, err := e.b.m.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if leasedOn(e.a.m) != 1 {
		t.Fatal("remote device not used")
	}
}

// A multi-device attach that fails partway rolls back the local and the
// cross-node leases it took.
func TestCrossNodeAttachPartialRollsBack(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	cb := e.b.dial("alice")
	cb.register(RegisteredDevice{Kind: "usbmuxd", Serial: "U", LocalID: "usb-U"})
	_, err := e.b.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "usbmuxd"}, {Kind: "adb"}, {Kind: "serial"}}})
	if !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("attach = %v, want not found", err)
	}
	if e.pa.releasedCount() != 1 {
		t.Fatalf("cross-node lease not rolled back (released %d)", e.pa.releasedCount())
	}
	eventually(t, func() bool { return leasedOn(e.a.m) == 0 }, "owner node lease rolled back")
	if leasedOn(e.b.m) != 0 {
		t.Fatal("local lease kept after rollback")
	}
	if got := e.b.m.EnvForJob("j1"); got != nil {
		t.Fatalf("EnvForJob after rollback = %v", got)
	}
}

type failingAttacher struct{ err error }

func (f failingAttacher) Candidates(context.Context, domain.RemoteDeviceSelector) ([]CrossNodeCandidate, error) {
	return nil, f.err
}

func (failingAttacher) Lease(context.Context, CrossNodeCandidate, CrossNodeLeaseRequest) (CrossNodeLease, error) {
	return CrossNodeLease{}, errors.New("unreachable")
}

// A cluster view that cannot be read fails the attach closed (503).
func TestCrossNodeAttachViewUnavailable(t *testing.T) {
	b := newEnv(t, nil)
	b.m.SetCrossNodeAttacher(failingAttacher{err: errors.New("no quorum")})
	_, err := b.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}}})
	if !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("attach = %v, want unavailable", err)
	}
}

func TestCrossNodeAttachIncompleteTargetFailsClosed(t *testing.T) {
	for name, req := range map[string]domain.RemoteDeviceAttachRequest{
		"job without attempt": {JobID: "j1"},
		"vm without instance": {VMID: "vm1"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCrossEnv(t, nil)
			e.ca.register(adb("A"))
			req.Principal = "agent-1"
			req.Selectors = []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}
			_, err := e.b.m.Attach(context.Background(), req)
			if !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
				t.Fatalf("err = %v, want the local not-found result", err)
			}
			e.pa.mu.Lock()
			n := len(e.pa.requests)
			e.pa.mu.Unlock()
			if n != 0 || leasedOn(e.a.m) != 0 {
				t.Fatalf("peer lease calls = %d, leased on A = %d; want none", n, leasedOn(e.a.m))
			}
		})
	}
}

func TestCrossNodeRequestIDStablePerAttachment(t *testing.T) {
	r := domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1"}
	if crossNodeRequestID(r, 0) != crossNodeRequestID(r, 0) {
		t.Fatal("request_id not stable across retries")
	}
	if crossNodeRequestID(r, 0) == crossNodeRequestID(r, 1) {
		t.Fatal("two devices of one target share a request_id")
	}
	r2 := r
	r2.AttemptID = "a2"
	if crossNodeRequestID(r, 0) == crossNodeRequestID(r2, 0) {
		t.Fatal("a later attempt reuses a request_id")
	}
	vm := domain.RemoteDeviceAttachRequest{VMID: "j1", VMInstanceID: "a1"}
	if crossNodeRequestID(r, 0) == crossNodeRequestID(vm, 0) {
		t.Fatal("job and VM targets collide")
	}
}

func TestCrossNodeAttachSendsExactTargetAndRequestID(t *testing.T) {
	e := newCrossEnv(t, nil)
	e.ca.register(adb("A"))
	req := domain.RemoteDeviceAttachRequest{JobID: "j1", AttemptID: "a1", Principal: "agent-1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}}
	if _, err := e.b.m.Attach(context.Background(), req); err != nil {
		t.Fatalf("attach: %v", err)
	}
	e.pa.mu.Lock()
	defer e.pa.mu.Unlock()
	if len(e.pa.requests) != 1 {
		t.Fatalf("requests = %+v", e.pa.requests)
	}
	got := e.pa.requests[0]
	if got.JobID != "j1" || got.AttemptID != "a1" || got.VMID != "" || got.RequestID != crossNodeRequestID(req, 0) {
		t.Fatalf("lease request = %+v", got)
	}
}
