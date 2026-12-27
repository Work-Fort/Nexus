// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// fakeOwnership is an in-memory cluster ownership FSM with the same CAS rules.
type fakeOwnership struct {
	mu       sync.Mutex
	rows     map[string]*OwnershipRow
	releases int
	renews   int
	failKey  map[string]error
	// projections by key: the committed lease (nil cleared) and revision
	proj    map[string]*nexusv1.RemoteDeviceLease
	projRev map[string]uint64
	syncErr error
}

func newFakeOwnership() *fakeOwnership {
	return &fakeOwnership{rows: map[string]*OwnershipRow{}, failKey: map[string]error{}, proj: map[string]*nexusv1.RemoteDeviceLease{}, projRev: map[string]uint64{}}
}

func (f *fakeOwnership) Enabled() bool { return true }

func (f *fakeOwnership) Read(_ context.Context, key string) (OwnershipRow, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[key]
	if !ok {
		return OwnershipRow{}, false, nil
	}
	return *r, true, nil
}

func (f *fakeOwnership) Claim(_ context.Context, req *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failKey[req.GetDeviceKey()]; err != nil {
		return nil, err
	}
	r, ok := f.rows[req.GetDeviceKey()]
	if ok && r.Active {
		if r.OwnerNodeID != req.GetOwnerNodeId() {
			return nil, ErrAlreadyOwned
		}
		return nil, fmt.Errorf("claim over an active session: %w", ErrStaleEpoch)
	}
	cur := uint64(0)
	id := req.GetDeviceId()
	if ok {
		cur = r.Epoch
		id = r.DeviceID
	}
	if req.GetExpectedPrevEpoch() != cur {
		return nil, ErrStaleEpoch
	}
	f.rows[req.GetDeviceKey()] = &OwnershipRow{Active: true, DeviceID: id, OwnerNodeID: req.GetOwnerNodeId(), SessionID: req.GetSessionId(), Epoch: cur + 1}
	return &nexusv1.ClaimRemoteDeviceOwnershipResponse{DeviceKey: req.GetDeviceKey(), DeviceId: id, RegistrationEpoch: cur + 1}, nil
}

func (f *fakeOwnership) Release(_ context.Context, req *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[req.GetDeviceKey()]
	if !ok || !r.Active || r.SessionID != req.GetSessionId() || r.Epoch != req.GetExpectedRegistrationEpoch() {
		return ErrStaleEpoch
	}
	r.Active = false
	f.releases++
	return nil
}

func (f *fakeOwnership) Renew(_ context.Context, req *nexusv1.RenewRemoteDeviceOwnershipRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renews++
	r, ok := f.rows[req.GetDeviceKey()]
	if !ok || !r.Active || r.SessionID != req.GetSessionId() || r.Epoch != req.GetExpectedRegistrationEpoch() {
		return ErrStaleEpoch
	}
	return nil
}

func (f *fakeOwnership) SyncLeaseProjection(_ context.Context, req *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.syncErr != nil {
		return 0, f.syncErr
	}
	r, ok := f.rows[req.GetDeviceKey()]
	if !ok || !r.Active || r.SessionID != req.GetSessionId() || r.Epoch != req.GetExpectedRegistrationEpoch() {
		return 0, ErrStaleEpoch
	}
	if f.projRev[req.GetDeviceKey()] != req.GetExpectedProjectionRevision() {
		return 0, ErrStaleProjection
	}
	f.projRev[req.GetDeviceKey()]++
	r.ProjectionRevision = f.projRev[req.GetDeviceKey()]
	f.proj[req.GetDeviceKey()] = req.GetLease()
	return f.projRev[req.GetDeviceKey()], nil
}

func (f *fakeOwnership) projection(key string) (*nexusv1.RemoteDeviceLease, uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.proj[key], f.projRev[key]
}

func (f *fakeOwnership) row(key string) OwnershipRow {
	r, _, _ := f.Read(context.Background(), key)
	return r
}

// A device is claimed in the cluster before "registered"; a refused claim in a
// multi-device frame gets an "error" frame and the rest of the set registers.
func TestRegisterClaimsBeforeRegisteredWithPartialFailure(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	// s2 is owned by another node; s3 duplicates in the frame
	own.rows[DeviceKey("alice", "adb", "s2")] = &OwnershipRow{Active: true, DeviceID: "rdev_other", OwnerNodeID: "node-b", SessionID: "x", Epoch: 4}
	c := e.dial("alice")
	c.send(map[string]any{"type": msgRegister, "devices": []RegisteredDevice{adb("s1"), adb("s2"), adb("s3"), adb("s3")}})
	if m := c.expect(msgError); m["code"] != "bad_device" {
		t.Fatalf("duplicate: %v", m)
	}
	if m := c.expect(msgError); m["code"] != "bad_device" {
		t.Fatalf("duplicate: %v", m)
	}
	if m := c.expect(msgError); m["code"] != "already_owned" {
		t.Fatalf("owned elsewhere: %v", m)
	}
	m := c.expect(msgRegistered)
	devs := m["devices"].([]any)
	if len(devs) != 1 || devs[0].(map[string]any)["serial"] != "s1" {
		t.Fatalf("registered = %v", m)
	}
	r := own.row(DeviceKey("alice", "adb", "s1"))
	if !r.Active || r.OwnerNodeID != "node-a" || r.Epoch != 1 || r.DeviceID != devs[0].(map[string]any)["id"] {
		t.Fatalf("cluster row = %+v", r)
	}
	if own.row(DeviceKey("alice", "adb", "s2")).OwnerNodeID != "node-b" {
		t.Fatal("other node's ownership changed")
	}
}

// A disconnect releases quiesced devices in the cluster; a reconnect claims at
// the next epoch and keeps the stable device ID.
func TestDisconnectReleasesAndReconnectBumpsEpoch(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	key := DeviceKey("alice", "adb", "s1")
	c := e.dial("alice")
	first := c.register(adb("s1"))
	_ = c.ws.Close()
	eventually(t, func() bool { return !own.row(key).Active }, "release after disconnect")
	c2 := e.dial("alice")
	second := c2.register(adb("s1"))
	if second[0].ID != first[0].ID {
		t.Fatalf("device id changed: %s -> %s", first[0].ID, second[0].ID)
	}
	if r := own.row(key); !r.Active || r.Epoch != 2 {
		t.Fatalf("row after reconnect = %+v", r)
	}
}

// Same-node reconnect racing the old tunnel: the old session is quiesced and
// released before the new session claims at the next epoch.
func TestSameNodeReconnectQuiescesOldSession(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	key := DeviceKey("alice", "adb", "s1")
	c1 := e.dial("alice")
	c1.register(adb("s1"))
	old := own.row(key)
	c2 := e.dial("alice")
	c2.register(adb("s1"))
	r := own.row(key)
	if !r.Active || r.Epoch != old.Epoch+1 || r.SessionID == old.SessionID {
		t.Fatalf("row = %+v, old %+v", r, old)
	}
}

// Unverified bridge teardown (an outstanding cleanup obligation) keeps the old
// session owned: the reconnect is refused and nothing is released.
func TestUnverifiedTeardownBlocksRelease(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	obls, err := OpenObligationStore(filepath.Join(t.TempDir(), "obl.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.m.SetObligations(obls)
	e.m.SetOwnership(own, "node-a")
	key := DeviceKey("alice", "adb", "s1")
	c1 := e.dial("alice")
	c1.register(adb("s1"))
	old := own.row(key)
	if err := obls.Record(CleanupObligation{DeviceKey: key, SessionID: old.SessionID, RegistrationEpoch: old.Epoch, DeviceID: old.DeviceID,
		LeaseID: "rdl_1", LeaseGeneration: 1, VMNodeID: "node-b", VMID: "vm1", VMInstanceID: "i1"}); err != nil {
		t.Fatal(err)
	}
	_ = c1.ws.Close()
	eventually(t, func() bool {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		return len(e.m.conns) == 0
	}, "tunnel cleanup")
	if r := own.row(key); !r.Active || r.SessionID != old.SessionID {
		t.Fatalf("released without verified teardown: %+v", r)
	}
	own.mu.Lock()
	n := own.releases
	own.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d releases without verified teardown", n)
	}
}

// After a restart, rows this node owns under a dead session are released once
// their cleanup obligations are clear; rows of live sessions are kept.
func TestReleaseStaleOwnedAfterRestart(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	obls, err := OpenObligationStore("", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.m.SetObligations(obls)
	e.m.SetOwnership(own, "node-a")
	c := e.dial("alice")
	c.register(adb("live"))
	liveRow := own.row(DeviceKey("alice", "adb", "live"))
	own.rows["k-old"] = &OwnershipRow{Active: true, DeviceID: "rdev_old", OwnerNodeID: "node-a", SessionID: "rds_dead", Epoch: 2}
	own.rows["k-busy"] = &OwnershipRow{Active: true, DeviceID: "rdev_busy", OwnerNodeID: "node-a", SessionID: "rds_dead2", Epoch: 5}
	if err := obls.Record(CleanupObligation{DeviceKey: "k-busy", SessionID: "rds_dead2", RegistrationEpoch: 5, DeviceID: "rdev_busy",
		LeaseID: "rdl_9", LeaseGeneration: 1, VMNodeID: "node-b", VMID: "vm1", VMInstanceID: "i1"}); err != nil {
		t.Fatal(err)
	}
	rows := []OwnedRow{
		{DeviceKey: DeviceKey("alice", "adb", "live"), DeviceID: liveRow.DeviceID, SessionID: liveRow.SessionID, Epoch: liveRow.Epoch},
		{DeviceKey: "k-old", DeviceID: "rdev_old", SessionID: "rds_dead", Epoch: 2},
		{DeviceKey: "k-busy", DeviceID: "rdev_busy", SessionID: "rds_dead2", Epoch: 5},
	}
	if left := e.m.ReleaseStaleOwned(context.Background(), rows); left != 1 {
		t.Fatalf("left = %d", left)
	}
	if own.row("k-old").Active {
		t.Fatal("stale row not released")
	}
	if !own.row("k-busy").Active {
		t.Fatal("row with unverified teardown released")
	}
	if !own.row(DeviceKey("alice", "adb", "live")).Active {
		t.Fatal("live session released")
	}
}

type activeOwnership struct {
	*fakeOwnership
	active bool
}

func (a *activeOwnership) CutoverActive() bool { return a.active }

// After the cutover, a targeted call without expected_registration_epoch is
// refused, and one naming an older registration is stale.
func TestCheckRegistrationEpochAfterCutover(t *testing.T) {
	e := newEnv(t, nil)
	own := &activeOwnership{fakeOwnership: newFakeOwnership()}
	e.m.SetOwnership(own, "node-a")
	c := e.dial("alice")
	id := c.register(adb("s1"))[0].ID
	epoch := e.m.RegistrationEpoch(id)
	if epoch == 0 {
		t.Fatal("no registration epoch")
	}
	if err := e.m.CheckRegistrationEpoch(id, 0); err != nil {
		t.Fatalf("zero epoch before the cutover: %v", err)
	}
	own.active = true
	if err := e.m.CheckRegistrationEpoch(id, 0); !errors.Is(err, ErrEpochRequired) {
		t.Fatalf("zero epoch after the cutover: %v", err)
	}
	if err := e.m.CheckRegistrationEpoch(id, epoch+1); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("stale epoch: %v", err)
	}
	if err := e.m.CheckRegistrationEpoch(id, epoch); err != nil {
		t.Fatalf("matching epoch: %v", err)
	}
}

// A grant commits its caller-safe projection before answering; the end of the
// lease clears it, ordered by revision, so a later lease is never erased. A
// grant whose projection cannot commit is rolled back (503).
func TestLeaseProjectionOrderedAndFailClosed(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	c := e.dial("alice")
	id := c.register(adb("s1"))[0].ID
	key := DeviceKey("alice", "adb", "s1")
	ctx := context.Background()
	l1, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Lessee: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	p, rev := own.projection(key)
	if p == nil || p.GetLeaseId() != l1.LeaseID || p.GetEndpoint() != "" || rev != 1 {
		t.Fatalf("projection after grant = %v rev %d", p, rev)
	}
	if err := e.m.Unlease(ctx, id); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { p, _ := own.projection(key); return p == nil }, "projection cleared")
	l2, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Lessee: "carol"})
	if err != nil {
		t.Fatal(err)
	}
	// a delayed clear for lease 1 arriving now must not erase lease 2
	e.m.mu.Lock()
	d := e.m.devices[id]
	e.m.mu.Unlock()
	e.m.clearProjection(d)
	if p, _ := own.projection(key); p == nil || p.GetLeaseId() != l2.LeaseID {
		t.Fatalf("delayed clear erased lease 2: %v", p)
	}
	if err := e.m.Unlease(ctx, id); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { p, _ := own.projection(key); return p == nil }, "projection cleared")
	// quorum loss: the grant is rolled back and fails closed
	own.mu.Lock()
	own.syncErr = errors.New("no quorum")
	own.mu.Unlock()
	if _, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Lessee: "dave"}); err == nil {
		t.Fatal("grant answered without a committed projection")
	}
	if l, _ := e.m.ActiveLease(id); l != "" {
		t.Fatalf("grant not rolled back: %s", l)
	}
}

// Attach replicates each lease's projection before answering; a projection that
// cannot commit rolls the whole attach back (fail closed).
func TestAttachReplicatesProjectionAndRollsBack(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	e.m.SetOwnership(own, "node-a")
	c := e.dial("alice")
	c.register(adb("s1"))
	key := DeviceKey("alice", "adb", "s1")
	ctx := context.Background()
	req := domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}},
		BindIP: "127.0.0.1", ClientIP: "127.0.0.1"}
	if _, err := e.m.Attach(ctx, req); err != nil {
		t.Fatal(err)
	}
	if p, rev := own.projection(key); p == nil || p.GetEndpoint() != "" || rev != 1 {
		t.Fatalf("projection after attach = %v rev %d", p, rev)
	}
	e.m.ReleaseVM(ctx, "vm1")
	eventually(t, func() bool { p, _ := own.projection(key); return p == nil }, "projection cleared")
	own.mu.Lock()
	own.syncErr = errors.New("no quorum")
	own.mu.Unlock()
	if _, err := e.m.Attach(ctx, req); err == nil {
		t.Fatal("attach answered without a committed projection")
	}
	for _, d := range e.m.List() {
		if d.Lease != nil {
			t.Fatalf("attach not rolled back: %+v", d.Lease)
		}
	}
}

// A lease granted before the cutover is replicated by the backfill; coverage is
// not reported until its projection commits.
func TestBackfillReplicatesExistingLease(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	id := c.register(adb("s1"))[0].ID
	ctx := context.Background()
	l, err := e.m.Lease(ctx, LeaseRequest{DeviceID: id, Lessee: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	own := newFakeOwnership()
	own.syncErr = errors.New("no quorum")
	e.m.SetOwnership(own, "node-a")
	if e.m.BackfillOwnership(ctx) {
		t.Fatal("backfill covered a lease whose projection did not commit")
	}
	own.mu.Lock()
	own.syncErr = nil
	own.mu.Unlock()
	if !e.m.BackfillOwnership(ctx) {
		t.Fatal("backfill retry did not cover")
	}
	if p, _ := own.projection(DeviceKey("alice", "adb", "s1")); p == nil || p.GetLeaseId() != l.LeaseID {
		t.Fatalf("backfilled projection = %v", p)
	}
}
