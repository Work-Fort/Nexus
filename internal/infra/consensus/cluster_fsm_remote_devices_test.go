// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

type rdHarness struct {
	t   *testing.T
	fsm *ClusterFSM
	idx uint64
}

func newRDHarness(t *testing.T) *rdHarness {
	t.Helper()
	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	t.Cleanup(func() { _ = fsm.Close() })
	h := &rdHarness{t: t, fsm: fsm}
	h.node("a1", RoleVoter, false)
	h.node("a2", RoleVoter, false)
	h.node("laptop", RoleNonVoter, true)
	h.node("wit", RoleWitness, false)
	return h
}

// apply applies cmd at the next index and returns the command's recorded result.
func (h *rdHarness) apply(op CoordinationOp, nodeID string, payload any) error {
	h.t.Helper()
	h.idx++
	raw, _ := json.Marshal(payload)
	reqID := fmt.Sprintf("req-%d", h.idx)
	b, _ := json.Marshal(CoordinationCommand{Op: op, NodeID: nodeID, Payload: raw, RequestID: reqID, ProposedAt: 1})
	if err := h.fsm.ApplyIndexed(h.idx, b); err != nil {
		h.t.Fatalf("ApplyIndexed %s: %v", op, err)
	}
	res, _ := h.fsm.results.take(reqID)
	return res
}

func (h *rdHarness) node(id string, role NodeRole, ephemeral bool) {
	h.t.Helper()
	if err := h.apply(OpUpsertNode, id, ClusterNodeRecord{ID: id, Role: role, Ephemeral: ephemeral}); err != nil {
		h.t.Fatalf("upsert node %s: %v", id, err)
	}
}

func (h *rdHarness) device(key string) ClusterRemoteDevice {
	h.t.Helper()
	d, ok, err := h.fsm.RemoteDevice(key)
	if err != nil || !ok {
		h.t.Fatalf("RemoteDevice(%s) = ok=%v err=%v", key, ok, err)
	}
	return d
}

func wantRDCheck(t *testing.T, err error, check string) {
	t.Helper()
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Check != check {
		t.Fatalf("result = %v, want check %q", err, check)
	}
}

func claim(key, owner, session string, prev uint64) RemoteDeviceClaim {
	return RemoteDeviceClaim{DeviceKey: key, DeviceID: "dev-" + key, OwnerNodeID: owner, SessionID: session, ExpectedPrevEpoch: prev}
}

func ref(key, owner, session string, epoch uint64) RemoteDeviceRef {
	return RemoteDeviceRef{DeviceKey: key, DeviceID: "dev-" + key, OwnerNodeID: owner, SessionID: session, ExpectedRegistrationEpoch: epoch}
}

func TestRemoteDevice_ClaimExclusiveNoTakeover(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if d := h.device("k1"); !d.Active || d.RegistrationEpoch != 1 || d.ProjectionRevision != 0 {
		t.Fatalf("after claim = %+v", d)
	}
	// replay is idempotent
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatalf("replayed claim: %v", err)
	}
	// another node cannot claim, even after liveness has long passed: no timeout takeover
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "a2", claim("k1", "a2", "s9", 1)), CheckAlreadyOwned)
	// same node, new session, without release first
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s2", 1)), CheckAlreadyOwned)
	// proposer must be the owner; witness cannot own
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "a2", claim("k2", "a1", "s1", 0)), CheckProposerMismatch)
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "wit", claim("k2", "wit", "s1", 0)), CheckNotOwner)
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "ghost", claim("k2", "ghost", "s1", 0)), CheckNotFound)
	// an unrelated device on another node is unaffected by k1's owner
	if err := h.apply(OpClaimRemoteDevice, "a2", claim("k3", "a2", "s3", 0)); err != nil {
		t.Fatalf("unrelated claim: %v", err)
	}
}

func TestRemoteDevice_ReconnectReleasesThenBumpsEpoch(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatal(err)
	}
	// release must name the exact session and epoch
	wantRDCheck(t, h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s-other", 1)), CheckSessionMismatch)
	wantRDCheck(t, h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s1", 7)), CheckEpochMismatch)
	wantRDCheck(t, h.apply(OpReleaseRemoteDevice, "a2", ref("k1", "a2", "s1", 1)), CheckNotOwner)
	if err := h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s1", 1)); err != nil {
		t.Fatalf("release: %v", err)
	}
	if d := h.device("k1"); d.Active || d.RegistrationEpoch != 1 {
		t.Fatalf("tombstone = %+v", d)
	}
	// a paused writer resuming after release cannot touch the tombstone
	wantRDCheck(t, h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: ref("k1", "a1", "s1", 1), ExpectedProjectionRevision: 1}), CheckNotActive)
	// the next claim must name the superseded epoch
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s2", 0)), CheckEpochMismatch)
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s2", 1)); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if d := h.device("k1"); !d.Active || d.RegistrationEpoch != 2 || d.SessionID != "s2" || d.ProjectionRevision != 0 {
		t.Fatalf("reclaimed = %+v", d)
	}
	// the old session's ref is now stale
	wantRDCheck(t, h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s1", 1)), CheckEpochMismatch)
}

func TestRemoteDevice_ProjectionRevisionOrdersLeases(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatal(err)
	}
	r := ref("k1", "a1", "s1", 1)
	sync := func(rev uint64, lease string) error {
		var raw json.RawMessage
		if lease != "" {
			raw = json.RawMessage(lease)
		}
		return h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: r, ExpectedProjectionRevision: rev, Lease: raw})
	}
	if err := sync(0, `{"lease":"L1"}`); err != nil { // grant lease 1 -> rev 1
		t.Fatal(err)
	}
	if err := sync(1, ""); err != nil { // clear lease 1 -> rev 2
		t.Fatal(err)
	}
	if err := sync(2, `{"lease":"L2"}`); err != nil { // grant lease 2 -> rev 3
		t.Fatal(err)
	}
	// a delayed clear for lease 1 (read at rev 1) cannot erase lease 2
	wantRDCheck(t, sync(1, ""), CheckStaleProjectionRevision)
	if err := sync(3, `{"lease":"L2","extended":2}`); err != nil { // extend -> rev 4
		t.Fatal(err)
	}
	// a delayed older extension cannot undo the newer one
	wantRDCheck(t, sync(3, `{"lease":"L2","extended":1}`), CheckStaleProjectionRevision)
	if d := h.device("k1"); d.ProjectionRevision != 4 || string(d.Lease) != `{"lease":"L2","extended":2}` {
		t.Fatalf("after syncs = %+v (lease %s)", d, d.Lease)
	}
	// epoch 0 is refused as invalid
	wantRDCheck(t, h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: ref("k1", "a1", "s1", 0)}), CheckInvalid)
}

func TestRemoteDevice_LivenessHidesButKeepsOwnership(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	c := claim("k1", "a1", "s1", 0)
	c.LivenessExpiresAt = 1000
	if err := h.apply(OpClaimRemoteDevice, "a1", c); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpRenewRemoteDevice, "a1", RemoteDeviceRenew{RemoteDeviceRef: ref("k1", "a1", "s1", 1), LivenessExpiresAt: 2000}); err != nil {
		t.Fatal(err)
	}
	live, err := h.fsm.LiveRemoteDevices(1500)
	if err != nil || len(live) != 1 {
		t.Fatalf("live at 1500 = %v, %v", live, err)
	}
	live, err = h.fsm.LiveRemoteDevices(5000)
	if err != nil || len(live) != 0 {
		t.Fatalf("live at 5000 = %v, %v", live, err)
	}
	// still exclusively owned
	wantRDCheck(t, h.apply(OpClaimRemoteDevice, "a2", claim("k1", "a2", "s2", 1)), CheckAlreadyOwned)
	if d := h.device("k1"); !d.Active {
		t.Fatalf("expired row lost ownership: %+v", d)
	}
}

func TestRemoteDevice_SnapshotRoundTripAndRedaction(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: ref("k1", "a1", "s1", 1), Lease: json.RawMessage(`{"x":1}`)}); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpClaimRemoteDevice, "a2", claim("k2", "a2", "s2", 0)); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpReleaseRemoteDevice, "a2", ref("k2", "a2", "s2", 1)); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpRecordNodeCapability, "a1", NodeCapabilityPayload{NodeID: "a1", Capability: RemoteDeviceOwnershipCapability}); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpPrepareRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpRecordRemoteDeviceCoverage, "a1", RemoteDeviceCoverage{NodeID: "a1", CutoverID: "c1", CoveredAtIndex: h.idx}); err != nil {
		t.Fatal(err)
	}
	data, err := h.fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := other.Restore(data); err != nil {
		t.Fatal(err)
	}
	want, _ := h.fsm.RemoteDevices()
	got, _ := other.RemoteDevices()
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) || len(got) != 2 {
		t.Fatalf("restored devices\n got %s\nwant %s", gb, wb)
	}
	if got[0].ProjectionRevision != 1 || got[1].Active || got[1].RegistrationEpoch != 1 {
		t.Fatalf("restored rows lost revision/tombstone: %s", gb)
	}
	wc, _ := h.fsm.RemoteDeviceCutoverState()
	gc, _ := other.RemoteDeviceCutoverState()
	if wc != gc || gc.State != RemoteDeviceCutoverPreparing || gc.PreparingIndex == 0 {
		t.Fatalf("restored cutover = %+v, want %+v", gc, wc)
	}
	if ok, _ := other.NodeHasCapability("a1", RemoteDeviceOwnershipCapability); !ok {
		t.Fatal("capability lost in restore")
	}
	// the public state never carries the private ownership rows
	pub, err := other.SnapshotState()
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := json.Marshal(pub)
	for _, s := range []string{"device_key", "session_id", "projection_revision", "remote_device"} {
		if json.Valid(pb) && containsStr(string(pb), s) {
			t.Fatalf("public cluster state exposes %q: %s", s, pb)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRemoteDevice_CutoverBarrier(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	capOf := func(n string) error {
		return h.apply(OpRecordNodeCapability, n, NodeCapabilityPayload{NodeID: n, Capability: RemoteDeviceOwnershipCapability})
	}
	// activate without prepare
	wantRDCheck(t, h.apply(OpActivateRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}), CheckCutoverState)
	if err := h.apply(OpPrepareRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}); err != nil {
		t.Fatal(err)
	}
	prep, _ := h.fsm.RemoteDeviceCutoverState()
	// a registration under preparing is dual-written (claims apply) before coverage
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s1", 0)); err != nil {
		t.Fatal(err)
	}
	// coverage before the barrier, or by another proposer, is refused
	wantRDCheck(t, h.apply(OpRecordRemoteDeviceCoverage, "a1", RemoteDeviceCoverage{NodeID: "a1", CutoverID: "c1", CoveredAtIndex: prep.PreparingIndex - 1}), CheckCutoverNotReady)
	wantRDCheck(t, h.apply(OpRecordRemoteDeviceCoverage, "a2", RemoteDeviceCoverage{NodeID: "a1", CutoverID: "c1", CoveredAtIndex: prep.PreparingIndex}), CheckProposerMismatch)
	for _, n := range []string{"a1", "a2", "laptop"} {
		if err := capOf(n); err != nil {
			t.Fatal(err)
		}
		if err := h.apply(OpRecordRemoteDeviceCoverage, n, RemoteDeviceCoverage{NodeID: n, CutoverID: "c1", CoveredAtIndex: h.idx}); err != nil {
			t.Fatalf("coverage %s: %v", n, err)
		}
	}
	// the witness has not recorded the capability yet (offline legacy replica)
	wantRDCheck(t, h.apply(OpActivateRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}), CheckMissingCapability)
	if err := capOf("wit"); err != nil {
		t.Fatal(err)
	}
	// a new node joins under preparing without coverage: activation refused
	h.node("a3", RoleVoter, false)
	if err := capOf("a3"); err != nil {
		t.Fatal(err)
	}
	wantRDCheck(t, h.apply(OpActivateRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}), CheckCutoverNotReady)
	if err := h.apply(OpRecordRemoteDeviceCoverage, "a3", RemoteDeviceCoverage{NodeID: "a3", CutoverID: "c1", CoveredAtIndex: h.idx}); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpActivateRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	// irreversible: no re-prepare
	wantRDCheck(t, h.apply(OpPrepareRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c2"}), CheckCutoverState)
	// a returning legacy node without the capability is refused
	wantRDCheck(t, h.apply(OpUpsertNode, "legacy", ClusterNodeRecord{ID: "legacy", Role: RoleVoter}), CheckMissingCapability)
	if err := h.apply(OpUpsertNode, "a1", ClusterNodeRecord{ID: "a1", Role: RoleVoter}); err != nil {
		t.Fatalf("upgraded node update refused: %v", err)
	}
}

// The caller-safe registration fields (owner, kind, serial, label, busy, connected and renewed
// times, last stream close) follow claim, renew and lease sync, survive snapshots, and the
// device_id stays stable across a reclaim of a tombstone.
func TestRemoteDevice_CallerSafeFieldsAndSnapshot(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	c := claim("k1", "a1", "s1", 0)
	c.DeviceOwner, c.Kind, c.Serial, c.Label, c.Busy, c.ConnectedAt = "u", "adb", "S1", "phone", true, 42
	if err := h.apply(OpClaimRemoteDevice, "a1", c); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpRenewRemoteDevice, "a1", RemoteDeviceRenew{RemoteDeviceRef: ref("k1", "a1", "s1", 1),
		LivenessExpiresAt: 99, Set: true, Label: "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: ref("k1", "a1", "s1", 1),
		LastStreamClose: json.RawMessage(`{"reason":"eof"}`)}); err != nil {
		t.Fatal(err)
	}
	d := h.device("k1")
	if d.DeviceOwner != "u" || d.Kind != "adb" || d.Serial != "S1" || d.Label != "renamed" || d.Busy ||
		d.ConnectedAt != 42 || d.LastRenewedAt == 0 || string(d.LastStreamClose) != `{"reason":"eof"}` || d.ProjectionRevision != 1 {
		t.Fatalf("fields = %+v", d)
	}
	data, err := h.fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := other.Restore(data); err != nil {
		t.Fatal(err)
	}
	got, ok, _ := other.RemoteDevice("k1")
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(d)
	if !ok || string(gb) != string(wb) {
		t.Fatalf("restored\n got %s\nwant %s", gb, wb)
	}
	if err := h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s1", 1)); err != nil {
		t.Fatal(err)
	}
	c2 := claim("k1", "a2", "s2", 1)
	c2.DeviceID = "rd_other"
	if err := h.apply(OpClaimRemoteDevice, "a2", c2); err != nil {
		t.Fatal(err)
	}
	if d := h.device("k1"); d.RegistrationEpoch != 2 || d.DeviceID != "dev-k1" {
		t.Fatalf("reclaim = %+v", d)
	}
}

// The read-only cutover readiness agrees with the barriers the state machine enforces.
func TestRemoteDevice_CutoverReadinessMatchesBarriers(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	capOf := func(n string) {
		if err := h.apply(OpRecordNodeCapability, n, NodeCapabilityPayload{NodeID: n, Capability: RemoteDeviceOwnershipCapability}); err != nil {
			t.Fatal(err)
		}
	}
	nodes, _ := h.fsm.Nodes()
	for _, n := range nodes {
		if n.ID != "wit" {
			capOf(n.ID)
		}
	}
	if prep, _, err := h.fsm.RemoteDeviceCutoverReadiness(""); err != nil || prep {
		t.Fatalf("prepare ready without the witness capability: %v %v", prep, err)
	}
	capOf("wit")
	if prep, _, _ := h.fsm.RemoteDeviceCutoverReadiness(""); !prep {
		t.Fatal("prepare not ready with every capability")
	}
	if err := h.apply(OpPrepareRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}); err != nil {
		t.Fatal(err)
	}
	if _, act, _ := h.fsm.RemoteDeviceCutoverReadiness("c1"); act {
		t.Fatal("activate ready without coverage")
	}
	for _, n := range nodes {
		if n.Role == RoleWitness || n.Removed {
			continue
		}
		if err := h.apply(OpRecordRemoteDeviceCoverage, n.ID, RemoteDeviceCoverage{NodeID: n.ID, CutoverID: "c1", CoveredAtIndex: h.idx}); err != nil {
			t.Fatal(err)
		}
		if ok, _ := h.fsm.RemoteDeviceCoverageRecorded(n.ID, "c1"); !ok {
			t.Fatalf("coverage of %s not reported", n.ID)
		}
	}
	if _, act, _ := h.fsm.RemoteDeviceCutoverReadiness("c1"); !act {
		t.Fatal("activate not ready with every barrier")
	}
	if err := h.apply(OpActivateRemoteDeviceCutover, "", RemoteDeviceCutoverPayload{CutoverID: "c1"}); err != nil {
		t.Fatalf("activate refused although ready: %v", err)
	}
}

// The observer hears of every change to which devices are connected or
// leased, after it is readable, and not of refused commands or renewals.
func TestRemoteDeviceObserver(t *testing.T) {
	h := newRDHarness(t)
	calls := 0
	h.fsm.SetRemoteDeviceObserver(func() {
		calls++
		if _, err := h.fsm.RemoteDevices(); err != nil {
			t.Errorf("read in observer: %v", err)
		}
	})
	want := func(what string, n int) {
		t.Helper()
		if calls != n {
			t.Fatalf("after %s: %d calls, want %d", what, calls, n)
		}
	}
	c := claim("k", "a1", "s1", 0)
	c.LivenessExpiresAt = 100
	if err := h.apply(OpClaimRemoteDevice, "a1", c); err != nil {
		t.Fatal(err)
	}
	want("claim", 1)
	if err := h.apply(OpClaimRemoteDevice, "a2", claim("k", "a2", "s2", 0)); err == nil {
		t.Fatal("second claim accepted")
	}
	want("refused claim", 1)
	d := h.device("k")
	ref := RemoteDeviceRef{DeviceKey: "k", DeviceID: d.DeviceID, OwnerNodeID: "a1", SessionID: "s1", ExpectedRegistrationEpoch: d.RegistrationEpoch}
	if err := h.apply(OpRenewRemoteDevice, "a1", RemoteDeviceRenew{RemoteDeviceRef: ref, LivenessExpiresAt: 200}); err != nil {
		t.Fatal(err)
	}
	want("renewal", 1)
	if err := h.apply(OpSyncRemoteDeviceLease, "a1", RemoteDeviceLeaseSync{RemoteDeviceRef: ref, Lease: json.RawMessage(`{"lease_id":"l"}`)}); err != nil {
		t.Fatal(err)
	}
	want("lease", 2)
	if err := h.apply(OpReleaseRemoteDevice, "a1", ref); err != nil {
		t.Fatal(err)
	}
	want("release", 3)
}

// session_only follows each claim, through a snapshot and into a table made by an older version.
func TestRemoteDevice_SessionOnly(t *testing.T) {
	t.Parallel()
	h := newRDHarness(t)
	c := claim("k1", "a1", "s1", 0)
	c.SessionOnly = true
	if err := h.apply(OpClaimRemoteDevice, "a1", c); err != nil {
		t.Fatal(err)
	}
	if !h.device("k1").SessionOnly {
		t.Fatal("session_only lost by the claim")
	}
	data, err := h.fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	other := newRDHarness(t)
	if err := other.fsm.Restore(data); err != nil {
		t.Fatal(err)
	}
	if !other.device("k1").SessionOnly {
		t.Fatal("session_only lost by the snapshot")
	}
	if err := h.apply(OpReleaseRemoteDevice, "a1", ref("k1", "a1", "s1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(OpClaimRemoteDevice, "a1", claim("k1", "a1", "s2", 1)); err != nil {
		t.Fatal(err)
	}
	if h.device("k1").SessionOnly {
		t.Fatal("session_only kept by a later claim without it")
	}

	if _, err := h.fsm.db.Exec(`ALTER TABLE cluster_remote_devices DROP COLUMN session_only`); err != nil {
		t.Fatal(err)
	}
	if err := initClusterFSMSchema(h.fsm.db); err != nil {
		t.Fatal(err)
	}
	if d := h.device("k1"); d.SessionOnly || d.SessionID != "s2" {
		t.Fatalf("row of an older version = %+v", d)
	}
}
