// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeBridgeVMs struct {
	mu  sync.Mutex
	vms map[string]BridgeVM
}

func (f *fakeBridgeVMs) set(vm BridgeVM) {
	f.mu.Lock()
	f.vms[vm.ID] = vm
	f.mu.Unlock()
}

func (f *fakeBridgeVMs) remove(id string) {
	f.mu.Lock()
	delete(f.vms, id)
	f.mu.Unlock()
}

func (f *fakeBridgeVMs) live(_ context.Context, id string) (BridgeVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[id]
	if !ok {
		return BridgeVM{}, ErrBridgeVMNotFound
	}
	return vm, nil
}

type fakeBridgeFirewall struct {
	mu      sync.Mutex
	allowed map[string]domain.RemoteDeviceForward
}

func (f *fakeBridgeFirewall) AllowRemoteDeviceForward(_ context.Context, fwd domain.RemoteDeviceForward) error {
	f.mu.Lock()
	f.allowed[fwd.LeaseID] = fwd
	f.mu.Unlock()
	return nil
}

func (f *fakeBridgeFirewall) RevokeRemoteDeviceForward(_ context.Context, fwd domain.RemoteDeviceForward) error {
	f.mu.Lock()
	delete(f.allowed, fwd.LeaseID)
	f.mu.Unlock()
	return nil
}

func (f *fakeBridgeFirewall) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.allowed)
}

// fakeDeviceNode stands in for node A: it confirms only reservations it
// holds, and echoes stream bytes.
type fakeDeviceNode struct {
	mu       sync.Mutex
	reserved map[string]uint64 // lease id -> generation it will confirm
	ended    chan string
	opened   atomic.Int32
}

func (a *fakeDeviceNode) confirm(_ context.Context, s BridgeSpec) (bool, time.Time, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.reserved[s.LeaseID]
	return ok && g == s.Generation, time.Time{}, nil
}

func (a *fakeDeviceNode) open(_ context.Context, _ BridgeSpec) (io.ReadWriteCloser, error) {
	a.opened.Add(1)
	c1, c2 := net.Pipe()
	go func() { _, _ = io.Copy(c2, c2); _ = c2.Close() }()
	return c1, nil
}

func (a *fakeDeviceNode) notify(_ context.Context, s BridgeSpec, reason string) {
	a.ended <- s.LeaseID + ":" + reason
}

func newTestBridgeHost(t *testing.T, fencePath string) (*BridgeHost, *fakeBridgeVMs, *fakeBridgeFirewall, *fakeDeviceNode) {
	t.Helper()
	vms := &fakeBridgeVMs{vms: map[string]BridgeVM{}}
	fw := &fakeBridgeFirewall{allowed: map[string]domain.RemoteDeviceForward{}}
	a := &fakeDeviceNode{reserved: map[string]uint64{}, ended: make(chan string, 16)}
	h, err := NewBridgeHost(BridgeHostOptions{
		Firewall: fw, FencePath: fencePath, LiveVM: vms.live,
		Confirm: a.confirm, OpenStream: a.open, NotifyEnded: a.notify,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h, vms, fw, a
}

func testSpec(lease string, gen uint64, vm, inst string) BridgeSpec {
	return BridgeSpec{LeaseID: lease, Generation: gen, DeviceID: "rdev_1", DeviceNodeID: "node-a", VMID: vm, VMInstanceID: inst, BridgeToken: "tok-" + lease}
}

func TestBridgeHostCreateIdempotentAndReplayFenced(t *testing.T) {
	h, vms, fw, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	ctx := context.Background()

	ep, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a")
	if err != nil || ep2 != ep {
		t.Fatalf("duplicate identical create: %q %v, want %q", ep2, err, ep)
	}
	if err := h.Delete(ctx, "rdl_1", 1, "vm1", "i1", "node-a", ""); err != nil {
		t.Fatal(err)
	}
	if fw.count() != 0 {
		t.Fatal("firewall rule left after delete")
	}
	// replay after teardown must not bind again
	if _, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("replayed create after teardown: %v", err)
	}
	// VM restarted: old instance is refused
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i2", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_2"] = 2
	if _, err := h.Create(ctx, testSpec("rdl_2", 2, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeVMInstance) {
		t.Fatalf("create for old vm instance: %v", err)
	}
	if fw.count() != 0 {
		t.Fatal("listener bound for a refused create")
	}
}

func TestBridgeHostPinsDeviceNode(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	ctx := context.Background()
	if _, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-c"); !errors.Is(err, ErrBridgeUnauthorizedPeer) {
		t.Fatalf("create from wrong peer: %v", err)
	}
	if _, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Update(ctx, "rdl_1", 1, "vm1", "i1", time.Now().Add(time.Hour), "node-c"); !errors.Is(err, ErrBridgeUnauthorizedPeer) {
		t.Fatalf("update from wrong peer: %v", err)
	}
	if err := h.Delete(ctx, "rdl_1", 1, "vm1", "i1", "node-c", ""); !errors.Is(err, ErrBridgeUnauthorizedPeer) {
		t.Fatalf("delete from wrong peer: %v", err)
	}
	if err := h.Delete(ctx, "rdl_1", 7, "vm1", "i1", "node-a", ""); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("delete with stale generation: %v", err)
	}
	if _, ok := h.lookupPinnedOK("rdl_1"); !ok {
		t.Fatal("bridge removed by a refused call")
	}
}

func (h *BridgeHost) lookupPinnedOK(id string) (BridgeSpec, bool) {
	s, _, ok := h.Get(id)
	return s, ok
}

// A delayed first delivery of a create that node A already rolled back must
// not bind: B asks A first and A no longer holds the reservation.
func TestBridgeHostDelayedRolledBackCreateRefused(t *testing.T) {
	h, vms, fw, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	ctx := context.Background()
	a.reserved["rdl_old"] = 4
	if _, err := h.Create(ctx, testSpec("rdl_old", 4, "vm1", "i1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	// gen 5 was reserved and rolled back by A before this delivery arrives
	if _, err := h.Create(ctx, testSpec("rdl_new", 5, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeConfirmRefused) {
		t.Fatalf("delayed rolled-back create: %v", err)
	}
	if _, ok := h.lookupPinnedOK("rdl_new"); ok {
		t.Fatal("rolled-back create bound")
	}
	if fw.count() != 1 {
		t.Fatalf("firewall rules = %d, want only the gen 4 one", fw.count())
	}
	// confirm errors forbid binding too
	h.opts.Confirm = func(context.Context, BridgeSpec) (bool, time.Time, error) {
		return false, time.Time{}, errors.New("timeout")
	}
	if _, err := h.Create(ctx, testSpec("rdl_x", 6, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeConfirmRefused) {
		t.Fatalf("create with failing confirm: %v", err)
	}
}

func TestBridgeHostDurableFences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fences.json")
	h, vms, _, a := newTestBridgeHost(t, path)
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 3
	if _, err := h.Create(context.Background(), testSpec("rdl_1", 3, "vm1", "i1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	h.Close()
	h2, vms2, _, a2 := newTestBridgeHost(t, path)
	vms2.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a2.reserved["rdl_1"] = 3
	if _, err := h2.Create(context.Background(), testSpec("rdl_1", 3, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("replay after restart: %v", err)
	}
}

// Two VMs with simultaneous grants: a socket from VM X's address to VM Y's
// listener is closed without opening a peer stream.
func TestBridgeHostPerSocketSourceIP(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vmx", InstanceID: "ix", IP: "127.0.0.2", Gateway: "127.0.0.1"})
	vms.set(BridgeVM{ID: "vmy", InstanceID: "iy", IP: "127.0.0.3", Gateway: "127.0.0.1"})
	a.reserved["rdl_x"] = 1
	a.reserved["rdl_y"] = 1
	ctx := context.Background()
	specX := testSpec("rdl_x", 1, "vmx", "ix")
	specX.DeviceID = "rdev_x"
	specY := testSpec("rdl_y", 1, "vmy", "iy")
	specY.DeviceID = "rdev_y"
	if _, err := h.Create(ctx, specX, "node-a"); err != nil {
		t.Fatal(err)
	}
	epY, err := h.Create(ctx, specY, "node-a")
	if err != nil {
		t.Fatal(err)
	}

	dialFrom := func(src string) net.Conn {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
		c, err := d.Dial("tcp", epY)
		if err != nil {
			t.Fatalf("cannot dial from %s: %v", src, err)
		}
		return c
	}

	bad := dialFrom("127.0.0.2")
	_ = bad.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := bad.Read(make([]byte, 1)); err == nil {
		t.Fatal("socket from VM X to VM Y's listener stayed open")
	}
	_ = bad.Close()
	if a.opened.Load() != 0 {
		t.Fatal("peer stream opened for a socket from the wrong VM")
	}

	good := dialFrom("127.0.0.3")
	defer good.Close()
	_ = good.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := good.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(good, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through bridge: %q %v", buf, err)
	}
	if a.opened.Load() != 1 {
		t.Fatalf("streams opened = %d, want 1", a.opened.Load())
	}

	// VM Y restarted: its next socket is refused and the bridge torn down
	vms.set(BridgeVM{ID: "vmy", InstanceID: "iy2", IP: "127.0.0.3", Gateway: "127.0.0.1"})
	again := dialFrom("127.0.0.3")
	_ = again.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := again.Read(make([]byte, 1)); err == nil {
		t.Fatal("socket from a restarted VM instance stayed open")
	}
	_ = again.Close()
	if a.opened.Load() != 1 {
		t.Fatal("peer stream opened for a restarted VM instance")
	}
}

// Node B cleans up on its own (expiry, VM release) with node A down.
func TestBridgeHostFailClosedCleanup(t *testing.T) {
	h, vms, fw, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	vms.set(BridgeVM{ID: "vm2", InstanceID: "i2", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	a.reserved["rdl_2"] = 1
	ctx := context.Background()
	s1 := testSpec("rdl_1", 1, "vm1", "i1")
	s1.ExpiresAt = time.Now().Add(50 * time.Millisecond)
	if _, err := h.Create(ctx, s1, "node-a"); err != nil {
		t.Fatal(err)
	}
	s2 := testSpec("rdl_2", 1, "vm2", "i2")
	s2.DeviceID = "rdev_2"
	if _, err := h.Create(ctx, s2, "node-a"); err != nil {
		t.Fatal(err)
	}
	// node A goes away: its notifications fail, cleanup must not depend on it
	h.opts.Confirm = func(context.Context, BridgeSpec) (bool, time.Time, error) {
		return false, time.Time{}, errors.New("node a unreachable")
	}
	select {
	case got := <-a.ended:
		if got != "rdl_1:lease expired" {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("local expiry did not tear the bridge down")
	}
	h.ReleaseVM(ctx, "vm2")
	select {
	case got := <-a.ended:
		if got != "rdl_2:vm stopped" {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReleaseVM did not tear the bridge down")
	}
	if fw.count() != 0 {
		t.Fatalf("firewall rules left: %d", fw.count())
	}
	if _, ok := h.lookupPinnedOK("rdl_1"); ok {
		t.Fatal("expired bridge still bound")
	}
}

func TestVMInstanceIDChangesPerRun(t *testing.T) {
	t0 := time.Unix(100, 0)
	if VMInstanceID("vm1", t0) == VMInstanceID("vm1", t0.Add(time.Nanosecond)) {
		t.Fatal("instance id did not change across runs")
	}
	if VMInstanceID("vm1", time.Time{}) != "" {
		t.Fatal("instance id for a VM that is not running")
	}
}

func TestBridgeHostPinnedCallsNeedVMIdentity(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	a.reserved["rdl_1"] = 1
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	ctx := context.Background()
	if _, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", "i1"}, {"vm1", ""}, {"", ""}} {
		if _, err := h.Update(ctx, "rdl_1", 1, c[0], c[1], time.Now().Add(time.Hour), "node-a"); !errors.Is(err, ErrBridgeValidation) {
			t.Errorf("update vm=%q inst=%q: %v", c[0], c[1], err)
		}
		if err := h.Delete(ctx, "rdl_1", 1, c[0], c[1], "node-a", ""); !errors.Is(err, ErrBridgeValidation) {
			t.Errorf("delete vm=%q inst=%q: %v", c[0], c[1], err)
		}
	}
	if _, _, ok := h.Get("rdl_1"); !ok {
		t.Fatal("bridge torn down by an unfenced call")
	}
}

// An UpdateDuration naming neither a deadline nor until_revoked keeps the
// bridge's current duration instead of clearing the deadline.
func TestBridgeHostUpdateDurationEmptyKeepsDeadline(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	ctx := context.Background()
	spec := testSpec("rdl_1", 1, "vm1", "i1")
	spec.ExpiresAt = time.Now().Add(time.Hour).Truncate(time.Second)
	if _, err := h.Create(ctx, spec, "node-a"); err != nil {
		t.Fatal(err)
	}
	got, err := h.UpdateDuration(ctx, "rdl_1", 1, "vm1", "i1", time.Time{}, false, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(spec.ExpiresAt) || got.UntilRevoked {
		t.Fatalf("empty update changed duration: expires %v until_revoked %v", got.ExpiresAt, got.UntilRevoked)
	}
	h.mu.Lock()
	armed := h.bridges["rdl_1"] != nil && h.bridges["rdl_1"].timer != nil
	h.mu.Unlock()
	if !armed {
		t.Fatal("empty update disarmed the expiry timer")
	}
	got, err = h.UpdateDuration(ctx, "rdl_1", 1, "vm1", "i1", time.Time{}, true, "node-a")
	if err != nil || !got.ExpiresAt.IsZero() || !got.UntilRevoked {
		t.Fatalf("until_revoked update: %+v %v", got, err)
	}
	got, err = h.UpdateDuration(ctx, "rdl_1", 1, "vm1", "i1", time.Time{}, false, "node-a")
	if err != nil || !got.ExpiresAt.IsZero() || !got.UntilRevoked {
		t.Fatalf("empty update after until_revoked: %+v %v", got, err)
	}
}
