// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func readSnapshot(t *testing.T, w *EndpointWriter, vmID string) (*nexusv1.RemoteDeviceEndpointSnapshot, string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.Dir(vmID), domain.RemoteDeviceEndpointsFile))
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var s nexusv1.RemoteDeviceEndpointSnapshot
	if err := wire.Unmarshal(b, &s); err != nil {
		t.Fatalf("unmarshal snapshot %q: %v", b, err)
	}
	return &s, string(b)
}

// revisions tracks that every snapshot read moves the revision forward.
type revisions struct {
	t    *testing.T
	last uint64
}

func (r *revisions) next(s *nexusv1.RemoteDeviceEndpointSnapshot) {
	r.t.Helper()
	if s.GetRevision() <= r.last {
		r.t.Fatalf("revision %d not after %d", s.GetRevision(), r.last)
	}
	r.last = s.GetRevision()
}

// newTestEndpointWriter returns a writer whose runs end before its directory
// is removed, so late callbacks never write into a directory being deleted.
func newTestEndpointWriter(t *testing.T) *EndpointWriter {
	t.Helper()
	return newTestEndpointWriterAt(t, t.TempDir())
}

// newTestEndpointWriterAt is newTestEndpointWriter over an existing root.
// Its runs end in a cleanup registered now, so call it after anything whose
// own cleanup could still deliver callbacks (newEnv closes its tunnels then):
// cleanups run last-registered first, and a late callback then finds no run.
func newTestEndpointWriterAt(t *testing.T, root string) *EndpointWriter {
	t.Helper()
	w := NewEndpointWriter(root, nil)
	t.Cleanup(func() {
		w.mu.Lock()
		var ids []string
		for id := range w.runs {
			ids = append(ids, id)
		}
		w.mu.Unlock()
		for _, id := range ids {
			w.Remove(id)
		}
	})
	return w
}

// Leak canaries for owner and lessee names. They contain uppercase letters,
// hyphens and digits outside the lowercase base32 alphabet ([a-z2-7]) used by
// random nxids, so a generated lease ID can never contain one by chance.
const (
	testVMOwner     = "vm-OWNER-99"
	testDeviceOwner = "device-OWNER-01"
	testLessee      = "lessee-BOB-99"
)

func vmResolver(id, inst string) VMResolver {
	return func(_ context.Context, ref string) (VMNetwork, error) {
		if ref != id {
			return VMNetwork{}, domain.ErrNotFound
		}
		return VMNetwork{ID: id, IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: testVMOwner, InstanceID: inst}, nil
	}
}

func TestEndpointWriterPrepareWritesEmptySnapshot(t *testing.T) {
	w := newTestEndpointWriter(t)
	dir, err := w.Prepare("vm1", "vm1@a")
	if err != nil {
		t.Fatal(err)
	}
	if dir != w.Dir("vm1") || filepath.Base(dir) != "remote-devices" {
		t.Fatalf("dir = %s", dir)
	}
	s, raw := readSnapshot(t, w, "vm1")
	if s.GetVmInstanceId() != "vm1@a" || s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("snapshot = %s", raw)
	}
	fi, err := os.Stat(filepath.Join(dir, domain.RemoteDeviceEndpointsFile))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("file mode = %v, %v", fi.Mode(), err)
	}
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o755 || !di.IsDir() {
		t.Fatalf("dir mode = %v, %v", di.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, domain.RemoteDeviceEndpointsFile+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
	if _, err := w.Prepare("../x", "i"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("path vm id: %v", err)
	}
	w.Remove("vm1")
	if _, err := os.Stat(filepath.Dir(dir)); !os.IsNotExist(err) {
		t.Fatalf("runtime directory not removed: %v", err)
	}
	if err := w.Refresh("vm1", ""); !errors.Is(err, ErrStaleVMInstance) {
		t.Fatalf("refresh after remove: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("refresh after remove recreated the directory")
	}
}

func TestEndpointsLocalLeaseLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	revs := &revisions{t: t}
	s, _ := readSnapshot(t, w, "vm1")
	revs.next(s)

	c := e.dial(testDeviceOwner)
	reg := c.register(adb("SERIAL-SECRET-1"))
	ctx := context.Background()

	// grant
	l, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour, Lessee: testLessee})
	if err != nil {
		t.Fatalf("lease: %v", err)
	}
	s, raw := readSnapshot(t, w, "vm1")
	revs.next(s)
	if len(s.GetEndpoints()) != 1 {
		t.Fatalf("after grant: %s", raw)
	}
	ep := s.GetEndpoints()[0]
	if ep.GetLeaseId() != l.LeaseID || ep.GetKind() != "adb" || ep.GetEndpoint() != l.Endpoint || ep.GetExpiresAt() == "" {
		t.Fatalf("endpoint = %s (lease %+v)", raw, l)
	}
	// Mask the random lease ID so a lowercase canary such as "token" can
	// never match inside it by chance.
	masked := strings.ReplaceAll(raw, l.LeaseID, "<lease-id>")
	for _, private := range []string{"SERIAL-SECRET-1", testDeviceOwner, testVMOwner, testLessee, reg[0].ID, "token"} {
		if strings.Contains(masked, private) {
			t.Fatalf("snapshot leaks %q: %s", private, raw)
		}
	}

	// extend
	if _, err := e.m.ExtendIf(ctx, ExtendRequest{DeviceID: reg[0].ID, TTL: 3 * time.Hour}, nil); err != nil {
		t.Fatalf("extend: %v", err)
	}
	s2, raw := readSnapshot(t, w, "vm1")
	revs.next(s2)
	if len(s2.GetEndpoints()) != 1 || s2.GetEndpoints()[0].GetExpiresAt() == ep.GetExpiresAt() {
		t.Fatalf("after extend: %s", raw)
	}

	// revoke
	if err := e.m.Unlease(ctx, reg[0].ID); err != nil {
		t.Fatalf("unlease: %v", err)
	}
	s, raw = readSnapshot(t, w, "vm1")
	revs.next(s)
	if len(s.GetEndpoints()) != 0 || s.GetVmInstanceId() != "vm1@a" {
		t.Fatalf("after revoke: %s", raw)
	}

	// expiry
	if _, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: 50 * time.Millisecond}); err != nil {
		t.Fatalf("lease: %v", err)
	}
	s, _ = readSnapshot(t, w, "vm1")
	revs.next(s)
	if len(s.GetEndpoints()) != 1 {
		t.Fatal("short lease not published")
	}
	eventually(t, func() bool { s, _ := readSnapshot(t, w, "vm1"); return len(s.GetEndpoints()) == 0 }, "expiry published")
	s, _ = readSnapshot(t, w, "vm1")
	revs.next(s)

	// tunnel disconnect
	if _, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour}); err != nil {
		t.Fatalf("lease: %v", err)
	}
	s, _ = readSnapshot(t, w, "vm1")
	revs.next(s)
	_ = c.ws.Close()
	eventually(t, func() bool { s, _ := readSnapshot(t, w, "vm1"); return len(s.GetEndpoints()) == 0 }, "disconnect published")
	s, _ = readSnapshot(t, w, "vm1")
	revs.next(s)
	if _, err := os.Stat(filepath.Join(w.Dir("vm1"), domain.RemoteDeviceEndpointsFile)); err != nil {
		t.Fatalf("snapshot file gone on empty state: %v", err)
	}
}

func TestEndpointsCreateTimeLeasesPublishedBeforeBoot(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	c := e.dial("alice")
	c.register(adb("A"))
	env, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{VMID: "vm1",
		Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}, BindIP: "127.0.0.1", ClientIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	s, raw := readSnapshot(t, w, "vm1")
	if s.GetRevision() != 2 || len(s.GetEndpoints()) != 1 || s.GetEndpoints()[0].GetEndpoint() != env["NEXUS_DEVICE_ADB"] {
		t.Fatalf("snapshot = %s, env = %v", raw, env)
	}
}

func TestEndpointsBridgeHostLifecycleAndPendingNotPublished(t *testing.T) {
	vms := &fakeBridgeVMs{vms: map[string]BridgeVM{}}
	fw := &fakeBridgeFirewall{allowed: map[string]domain.RemoteDeviceForward{}}
	a := &fakeDeviceNode{reserved: map[string]uint64{}, ended: make(chan string, 16)}
	w := newTestEndpointWriter(t)
	var mu sync.Mutex
	var seenDuringConfirm []int
	h, err := NewBridgeHost(BridgeHostOptions{
		Firewall: fw, LiveVM: vms.live, OpenStream: a.open, NotifyEnded: a.notify,
		Confirm: func(ctx context.Context, s BridgeSpec) (bool, time.Time, error) {
			snap, _ := readSnapshot(t, w, s.VMID)
			mu.Lock()
			seenDuringConfirm = append(seenDuringConfirm, len(snap.GetEndpoints()))
			mu.Unlock()
			return a.confirm(ctx, s)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	h.SetEndpointWriter(w)
	vms.set(BridgeVM{ID: "vm1", InstanceID: "vm1@a", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	revs := &revisions{t: t}
	s, _ := readSnapshot(t, w, "vm1")
	revs.next(s)
	ctx := context.Background()

	// A reservation the device node does not confirm is never published.
	spec := testSpec("rdl_1", 1, "vm1", "vm1@a")
	spec.DeviceKind = "ADB"
	if _, err := h.Create(ctx, spec, "node-a"); !errors.Is(err, ErrBridgeConfirmRefused) {
		t.Fatalf("unconfirmed create: %v", err)
	}
	if s, _ := readSnapshot(t, w, "vm1"); s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatal("unconfirmed reservation published")
	}

	// bind
	a.mu.Lock()
	a.reserved["rdl_2"] = 2
	a.mu.Unlock()
	spec = testSpec("rdl_2", 2, "vm1", "vm1@a")
	spec.DeviceKind = "ADB"
	spec.ExpiresAt = time.Now().Add(time.Hour)
	endpoint, err := h.Create(ctx, spec, "node-a")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	mu.Lock()
	for _, n := range seenDuringConfirm {
		if n != 0 {
			t.Fatalf("pending bridge published before bind: %v", seenDuringConfirm)
		}
	}
	mu.Unlock()
	// Bound and confirmed, but the device node has not committed: not
	// published.
	if s, raw := readSnapshot(t, w, "vm1"); s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("bridge published before the device node's commit: %s", raw)
	}
	if !w.Issued("vm1", "vm1@a", endpoint) {
		t.Fatal("bound endpoint not marked issued before its commit")
	}

	// commit: the device node's first update after the bind
	if _, err := h.Update(ctx, "rdl_2", 2, "vm1", "vm1@a", spec.ExpiresAt, "node-a"); err != nil {
		t.Fatalf("commit: %v", err)
	}
	s, raw := readSnapshot(t, w, "vm1")
	revs.next(s)
	if s.GetRevision() != 2 || len(s.GetEndpoints()) != 1 || s.GetEndpoints()[0].GetEndpoint() != endpoint || s.GetEndpoints()[0].GetKind() != "adb" ||
		s.GetEndpoints()[0].GetLeaseId() != "rdl_2" || s.GetEndpoints()[0].GetExpiresAt() == "" {
		t.Fatalf("after commit: %s", raw)
	}
	if strings.Contains(raw, spec.BridgeToken) || strings.Contains(raw, "rdev_1") || strings.Contains(raw, "node-a") {
		t.Fatalf("snapshot leaks private fields: %s", raw)
	}

	// update
	if _, err := h.Update(ctx, "rdl_2", 2, "vm1", "vm1@a", time.Now().Add(5*time.Hour), "node-a"); err != nil {
		t.Fatalf("update: %v", err)
	}
	s2, raw := readSnapshot(t, w, "vm1")
	revs.next(s2)
	if s2.GetEndpoints()[0].GetExpiresAt() == s.GetEndpoints()[0].GetExpiresAt() {
		t.Fatalf("after update: %s", raw)
	}

	// teardown
	if err := h.Delete(ctx, "rdl_2", 2, "vm1", "vm1@a", "node-a", ""); err != nil {
		t.Fatalf("delete: %v", err)
	}
	s, raw = readSnapshot(t, w, "vm1")
	revs.next(s)
	if len(s.GetEndpoints()) != 0 {
		t.Fatalf("after teardown: %s", raw)
	}
	if fw.count() != 0 {
		t.Fatal("firewall rule left behind")
	}

	// A bridge bound but rolled back before its commit never appears.
	before := revs.last
	a.mu.Lock()
	a.reserved["rdl_3"] = 3
	a.mu.Unlock()
	spec = testSpec("rdl_3", 3, "vm1", "vm1@a")
	rolled, err := h.Create(ctx, spec, "node-a")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := h.Delete(ctx, "rdl_3", 3, "vm1", "vm1@a", "node-a", "bridge commit failed"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if s, raw := readSnapshot(t, w, "vm1"); s.GetRevision() != before || len(s.GetEndpoints()) != 0 {
		t.Fatalf("rolled-back bridge published: %s", raw)
	}
	if !w.Issued("vm1", "vm1@a", rolled) {
		t.Fatal("rolled-back bridge's endpoint may be reused in this run")
	}
}

func TestEndpointsStaleInstanceCallbacksRejected(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@old"))
	if _, err := w.Prepare("vm1", "vm1@old"); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	// The VM restarts: a new run.
	if _, err := w.Prepare("vm1", "vm1@new"); err != nil {
		t.Fatal(err)
	}
	s, raw := readSnapshot(t, w, "vm1")
	if s.GetVmInstanceId() != "vm1@new" || s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("old run's lease reached the new run: %s", raw)
	}
	if err := w.Refresh("vm1", "vm1@old"); !errors.Is(err, ErrStaleVMInstance) {
		t.Fatalf("stale refresh: %v", err)
	}
	if w.Issued("vm1", "vm1@old", l.Endpoint) {
		t.Fatal("old run still answers Issued")
	}
	// The old run's lease ending is a stale callback: no write.
	if err := e.m.Unlease(context.Background(), reg[0].ID); err != nil {
		t.Fatal(err)
	}
	if s, raw := readSnapshot(t, w, "vm1"); s.GetVmInstanceId() != "vm1@new" || s.GetRevision() != 1 {
		t.Fatalf("stale callback overwrote the new run: %s", raw)
	}

	// Bridge callbacks of the old run are rejected the same way.
	h, vms, _, a := newTestBridgeHost(t, "")
	h.SetEndpointWriter(w)
	vms.set(BridgeVM{ID: "vm1", InstanceID: "vm1@old", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_9"] = 9
	if _, err := h.Create(context.Background(), testSpec("rdl_9", 9, "vm1", "vm1@old"), "node-a"); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := h.Update(context.Background(), "rdl_9", 9, "vm1", "vm1@old", time.Now().Add(time.Hour), "node-a"); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if s, raw := readSnapshot(t, w, "vm1"); s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("old run's bridge reached the new run: %s", raw)
	}
}

func TestEndpointsRevocationIndependentOfFileAndNoPortReuse(t *testing.T) {
	var mu sync.Mutex
	force := ""
	listen := func(network, addr string) (net.Listener, error) {
		mu.Lock()
		f := force
		force = ""
		mu.Unlock()
		if f != "" {
			return net.Listen(network, f)
		}
		return net.Listen(network, addr)
	}
	e := newEnv(t, func(o *Options) { o.Listen = listen })
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"))
	ctx := context.Background()
	l1, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := readSnapshot(t, w, "vm1"); len(s.GetEndpoints()) != 1 {
		t.Fatal("lease not published")
	}
	tcp, err := net.Dial("tcp", l1.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	open := c.expect(msgStreamOpen)
	c.send(map[string]any{"type": msgStreamReady, "stream_id": open["stream_id"]})

	// The guest never rereads, and the snapshot can't even be written.
	if err := os.RemoveAll(w.Dir("vm1")); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Unlease(ctx, reg[0].ID); err != nil {
		t.Fatal(err)
	}
	_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := tcp.Read(make([]byte, 1)); err == nil {
		t.Fatal("active stream survived the revoke")
	}
	if _, err := net.DialTimeout("tcp", l1.Endpoint, time.Second); err == nil {
		t.Fatal("listener still accepts after revoke")
	}
	if fwd, _, _ := e.fw.snapshot(); len(fwd) != 0 {
		t.Fatalf("firewall rule left behind: %v", fwd)
	}

	// The kernel hands the old port back: the replacement lease must not
	// take an endpoint the run already saw.
	mu.Lock()
	force = l1.Endpoint
	mu.Unlock()
	l2, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[1].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	used := force == ""
	mu.Unlock()
	if !used {
		t.Fatal("the reused port was never offered")
	}
	if l2.Endpoint == l1.Endpoint {
		t.Fatalf("replacement lease reuses the stale endpoint %s", l1.Endpoint)
	}
	if _, err := net.DialTimeout("tcp", l1.Endpoint, time.Second); err == nil {
		t.Fatal("stale endpoint reaches something after the replacement lease")
	}
}

func TestEndpointsMissedEventsRecoverFromLatestSnapshot(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"), adb("C"))
	ctx := context.Background()
	first, _ := readSnapshot(t, w, "vm1")
	var leases []string
	for _, d := range reg {
		l, err := e.m.Lease(ctx, LeaseRequest{DeviceID: d.ID, VMRef: "vm1", TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		leases = append(leases, l.LeaseID)
	}
	if err := e.m.Unlease(ctx, reg[1].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ExtendIf(ctx, ExtendRequest{DeviceID: reg[2].ID, TTL: 2 * time.Hour}, nil); err != nil {
		t.Fatal(err)
	}
	// A reader that saw only the first and the latest snapshot.
	last, raw := readSnapshot(t, w, "vm1")
	if last.GetRevision() <= first.GetRevision()+1 {
		t.Fatalf("expected skipped revisions: %d -> %d", first.GetRevision(), last.GetRevision())
	}
	var got []string
	for _, ep := range last.GetEndpoints() {
		got = append(got, ep.GetLeaseId())
	}
	want := []string{leases[0], leases[2]}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("active set = %v, want %v (%s)", got, want, raw)
	}
	for _, ep := range last.GetEndpoints() {
		if d, _ := e.m.Get(reg[0].ID); ep.GetLeaseId() == leases[0] && d.Lease.Endpoint != ep.GetEndpoint() {
			t.Fatalf("endpoint %s != %s", ep.GetEndpoint(), d.Lease.Endpoint)
		}
	}
}

func TestEndpointWriterResumeContinuesRevisions(t *testing.T) {
	root := t.TempDir()
	e := newEnv(t, nil)
	w := newTestEndpointWriterAt(t, root)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"))
	if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	before, _ := readSnapshot(t, w, "vm1")

	// A new daemon: the leases are gone, the VM run is not.
	w2 := newTestEndpointWriterAt(t, root)
	if err := w2.Resume("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	after, raw := readSnapshot(t, w2, "vm1")
	if after.GetRevision() != before.GetRevision()+1 || len(after.GetEndpoints()) != 0 || after.GetVmInstanceId() != "vm1@a" {
		t.Fatalf("resume: %s (before revision %d)", raw, before.GetRevision())
	}
	// Another run on disk starts over.
	if err := w2.Resume("vm1", "vm1@b"); err != nil {
		t.Fatal(err)
	}
	if s, raw := readSnapshot(t, w2, "vm1"); s.GetRevision() != 1 || s.GetVmInstanceId() != "vm1@b" {
		t.Fatalf("resume of another run: %s", raw)
	}
}

func TestEndpointsCallbacksMustNameARun(t *testing.T) {
	w := newTestEndpointWriter(t)
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	if err := w.Refresh("vm1", ""); !errors.Is(err, ErrStaleVMInstance) {
		t.Fatalf("refresh without a run instance: %v", err)
	}
	w.MarkIssued("vm1", "", "127.0.0.1:1")
	if w.Issued("vm1", "", "127.0.0.1:1") || w.Issued("vm1", "vm1@a", "127.0.0.1:1") {
		t.Fatal("a callback without a run instance reached the live run")
	}
}

func TestEndpointsDelayedCallbackOfEndedLeaseCannotTouchReplacement(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"))
	ctx := context.Background()
	l1, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.m.mu.Lock()
	old := e.m.leases[l1.LeaseID]
	e.m.mu.Unlock()
	if err := e.m.Unlease(ctx, reg[0].ID); err != nil {
		t.Fatal(err)
	}
	l2, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[1].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	want, wantRaw := readSnapshot(t, w, "vm1")
	if len(want.GetEndpoints()) != 1 || want.GetEndpoints()[0].GetLeaseId() != l2.LeaseID {
		t.Fatalf("replacement not published: %s", wantRaw)
	}

	// The ended lease's callbacks arrive late, with the same run instance.
	e.m.notifyEndpoints(old)
	w.Notify("vm1", "vm1@a")
	got, raw := readSnapshot(t, w, "vm1")
	if raw != wantRaw || got.GetRevision() != want.GetRevision() {
		t.Fatalf("delayed callback changed the snapshot:\n%s\nwant\n%s", raw, wantRaw)
	}

	// And after the VM restarted, they are stale.
	if _, err := w.Prepare("vm1", "vm1@b"); err != nil {
		t.Fatal(err)
	}
	e.m.notifyEndpoints(old)
	if err := w.Refresh("vm1", "vm1@a"); !errors.Is(err, ErrStaleVMInstance) {
		t.Fatalf("old run refresh: %v", err)
	}
	if s, raw := readSnapshot(t, w, "vm1"); s.GetVmInstanceId() != "vm1@b" || s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("old run's leases reached the new run: %s", raw)
	}
}

func TestEndpointsLeasesWithoutRunBindToNextRun(t *testing.T) {
	e := newEnv(t, nil)
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	// The store has no running instance yet: create time, or boot.
	e.m.SetVMResolver(vmResolver("vm1", ""))
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"))
	ctx := context.Background()
	l1, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	e.m.mu.Lock()
	inst := e.m.leases[l1.LeaseID].vmInstance
	e.m.mu.Unlock()
	if inst != "vm1@a" {
		t.Fatalf("create-time lease bound to %q", inst)
	}
	// Granted while the run is prepared but not yet recorded as running.
	l2, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[1].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	s, raw := readSnapshot(t, w, "vm1")
	var got []string
	for _, ep := range s.GetEndpoints() {
		got = append(got, ep.GetLeaseId())
	}
	want := []string{l1.LeaseID, l2.LeaseID}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("active set = %v, want %v (%s)", got, want, raw)
	}

	// Bound leases never move to a later run.
	if _, err := w.Prepare("vm1", "vm1@b"); err != nil {
		t.Fatal(err)
	}
	if s, raw := readSnapshot(t, w, "vm1"); len(s.GetEndpoints()) != 0 {
		t.Fatalf("earlier run's leases reached the new run: %s", raw)
	}
}

func TestEndpointsBoundEndpointNeverReusedEvenIfUnpublished(t *testing.T) {
	var mu sync.Mutex
	force := ""
	listen := func(network, addr string) (net.Listener, error) {
		mu.Lock()
		f := force
		force = ""
		mu.Unlock()
		if f != "" {
			return net.Listen(network, f)
		}
		return net.Listen(network, addr)
	}
	e := newEnv(t, func(o *Options) { o.Listen = listen })
	w := newTestEndpointWriter(t)
	e.m.SetEndpointWriter(w)
	e.m.SetVMResolver(vmResolver("vm1", "vm1@a"))
	if _, err := w.Prepare("vm1", "vm1@a"); err != nil {
		t.Fatal(err)
	}
	// Every snapshot write fails from here on.
	if err := os.RemoveAll(w.Dir("vm1")); err != nil {
		t.Fatal(err)
	}
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"))
	ctx := context.Background()
	l1, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[0].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !w.Issued("vm1", "vm1@a", l1.Endpoint) {
		t.Fatal("bound endpoint not issued though its snapshot was never written")
	}
	if err := e.m.Unlease(ctx, reg[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", l1.Endpoint, time.Second); err == nil {
		t.Fatal("revoked endpoint still accepts")
	}
	mu.Lock()
	force = l1.Endpoint
	mu.Unlock()
	l2, err := e.m.Lease(ctx, LeaseRequest{DeviceID: reg[1].ID, VMRef: "vm1", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if l2.Endpoint == l1.Endpoint {
		t.Fatalf("replacement lease reuses the unpublished endpoint %s", l1.Endpoint)
	}
	if _, err := net.DialTimeout("tcp", l1.Endpoint, time.Second); err == nil {
		t.Fatal("stale endpoint reaches the replacement lease")
	}
}
