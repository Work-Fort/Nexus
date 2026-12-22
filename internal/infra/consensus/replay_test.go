// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// openSolo opens a single-voter node persisted at path and makes it leader.
func openSolo(t *testing.T, path string, elect bool) *RaftNode {
	t.Helper()
	net := NewInMemNetwork()
	n, err := NewRaftNode(RaftConfig{
		ID: "solo", Role: RoleVoter, Peers: []PeerConfig{{ID: "solo", Role: RoleVoter}},
		DBPath: path, UseClusterFSM: true, Transport: net.TransportFor("solo"),
	})
	if err != nil {
		t.Fatalf("NewRaftNode: %v", err)
	}
	net.Register(n)
	if elect {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if won, err := n.StartElection(ctx); err != nil || !won {
			t.Fatalf("election = (%v, %v)", won, err)
		}
	}
	return n
}

func proposeChecked(t *testing.T, n *RaftNode, cmd CoordinationCommand) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return n.ProposeChecked(ctx, cmd)
}

func wantCheck(t *testing.T, err error, check string) {
	t.Helper()
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Check != check {
		t.Fatalf("err = %v, want %s", err, check)
	}
}

// A refused condition in the log must not stop a restart: it is a recorded result, not an
// apply error.
func TestRaft_RestartWithRefusedEntriesInLog(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "solo.db")
	n := openSolo(t, path, true)

	if err := proposeChecked(t, n, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"})); err != nil {
		t.Fatal(err)
	}
	wantCheck(t, proposeChecked(t, n, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-b", Name: "alpha", Node: "solo"})), CheckNameExists)
	wantCheck(t, proposeChecked(t, n, ownCmd(t, OpCommitMove, OwnershipPayload{MoveID: "nope"})), CheckNotFound)
	var stale CoordinationCommand
	if err := json.Unmarshal(setPolicyCmd(t, "p", i64(7)), &stale); err != nil {
		t.Fatal(err)
	}
	if err := proposeChecked(t, n, stale); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("stale policy = %v", err)
	}
	applied := n.ClusterFSM().AppliedIndex()
	if applied == 0 {
		t.Fatal("applied index not recorded")
	}
	_ = n.Close()

	r := openSolo(t, path, false)
	defer func() { _ = r.Close() }()
	fsm := r.ClusterFSM()
	if got := fsm.AppliedIndex(); got != applied {
		t.Fatalf("applied index after restart = %d, want %d", got, applied)
	}
	if id, ok, err := fsm.VMName("alpha"); err != nil || !ok || id != "vm-a" {
		t.Fatalf("alpha = (%q, %v, %v)", id, ok, err)
	}
	if _, ok, _ := fsm.VM("vm-b"); ok {
		t.Fatal("refused reservation created a record")
	}
	if _, ok, _ := fsm.ActivePolicy(); ok {
		t.Fatal("refused policy was stored")
	}
}

// Without a snapshot, a restart replays the whole log over tables that already hold it. Entries
// already applied must be skipped, or reserve/delete/reserve and a decided move replay wrongly.
func TestRaft_RestartReplaysOverPopulatedTablesWithoutSnapshot(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "solo.db")
	n := openSolo(t, path, true)

	steps := []struct {
		cmd   CoordinationCommand
		check string
	}{
		{ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"}), ""},
		{CoordinationCommand{Op: OpDeleteVM, Key: "vm-a", NodeID: "solo"}, ""},
		{ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-c", Name: "alpha", Node: "solo"}), ""},
		{ownCmd(t, OpBeginMove, OwnershipPayload{MoveID: "m1", VMID: "vm-c", From: "solo", To: "other", Epoch: 1}), ""},
		{ownCmd(t, OpCommitMove, OwnershipPayload{MoveID: "m1"}), ""},
		{ownCmd(t, OpAbortMove, OwnershipPayload{MoveID: "m1"}), CheckMoveDecided},
		{ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-c", Name: "alpha", Node: "solo"}), CheckNotOwner},
		{ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"}), CheckNameExists},
	}
	for i, s := range steps {
		err := proposeChecked(t, n, s.cmd)
		if s.check == "" && err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if s.check != "" {
			wantCheck(t, err, s.check)
		}
	}
	before, err := n.ClusterFSM().SnapshotState()
	if err != nil {
		t.Fatal(err)
	}
	if n.lastSnapshotIdx > 1 {
		t.Fatalf("test needs a log without a snapshot, got snapshot at %d", n.lastSnapshotIdx)
	}
	_ = n.Close()

	r := openSolo(t, path, false)
	defer func() { _ = r.Close() }()
	after, err := r.ClusterFSM().SnapshotState()
	if err != nil {
		t.Fatal(err)
	}
	assertOwnershipState(t, after)
	if !sameOwnership(before, after) {
		t.Fatalf("state changed across restart:\nbefore %+v\nafter  %+v", before, after)
	}
}

func assertOwnershipState(t *testing.T, s ClusterStateSnapshot) {
	t.Helper()
	if len(s.VMs) != 1 || s.VMs[0].ID != "vm-c" || s.VMs[0].OwnerNode != "other" || s.VMs[0].Epoch != 2 || s.VMs[0].MoveID != "" {
		t.Fatalf("vms = %+v", s.VMs)
	}
	if len(s.VMNames) != 1 || s.VMNames[0] != (ClusterVMNameRecord{Name: "alpha", VMID: "vm-c"}) {
		t.Fatalf("names = %+v", s.VMNames)
	}
	if len(s.Moves) != 1 || s.Moves[0].Decided != MoveCommitted {
		t.Fatalf("moves = %+v", s.Moves)
	}
}

func sameOwnership(a, b ClusterStateSnapshot) bool {
	strip := func(s ClusterStateSnapshot) string {
		for i := range s.VMs {
			s.VMs[i].UpdatedAt = 0
		}
		for i := range s.Moves {
			s.Moves[i].UpdatedAt = 0
		}
		raw, _ := json.Marshal([]any{s.VMs, s.VMNames, s.Moves})
		return string(raw)
	}
	return strip(a) == strip(b)
}

// The FSM keeps its applied index with the tables: a new ClusterFSM on the same database skips
// what is already there, and the index travels with snapshots.
func TestClusterFSM_ApplyIndexedSkipsAppliedEntriesAndRestoresIndex(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "fsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	log := [][]byte{}
	for _, c := range []CoordinationCommand{
		ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"}),
		{Op: OpDeleteVM, Key: "vm-a", NodeID: "solo"},
		ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-c", Name: "alpha", Node: "solo"}),
		ownCmd(t, OpBeginMove, OwnershipPayload{MoveID: "m1", VMID: "vm-c", From: "solo", To: "other", Epoch: 1}),
		ownCmd(t, OpCommitMove, OwnershipPayload{MoveID: "m1"}),
		ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"}),
	} {
		raw, _ := json.Marshal(c)
		log = append(log, raw)
	}
	replay := func(f *ClusterFSM) {
		t.Helper()
		for i, e := range log {
			if err := f.ApplyIndexed(uint64(i+2), e); err != nil {
				t.Fatalf("apply %d: %v", i+2, err)
			}
		}
	}

	f1, err := NewClusterFSM(db)
	if err != nil {
		t.Fatal(err)
	}
	replay(f1)
	if f1.AppliedIndex() != uint64(len(log)+1) {
		t.Fatalf("applied = %d", f1.AppliedIndex())
	}
	replay(f1) // same process, same entries: all skipped
	s1, _ := f1.SnapshotState()
	assertOwnershipState(t, s1)

	f2, err := NewClusterFSM(db) // a restart over the same tables
	if err != nil {
		t.Fatal(err)
	}
	if f2.AppliedIndex() != f1.AppliedIndex() {
		t.Fatalf("persisted applied = %d, want %d", f2.AppliedIndex(), f1.AppliedIndex())
	}
	replay(f2)
	s2, _ := f2.SnapshotState()
	if !sameOwnership(s1, s2) {
		t.Fatalf("replay changed state:\n%+v\n%+v", s1, s2)
	}

	// Tables from a release without the index: the replay re-applies everything and must
	// still neither fail nor change the outcome.
	if _, err := db.Exec(`DELETE FROM cluster_fsm_local`); err != nil {
		t.Fatal(err)
	}
	f3, err := NewClusterFSM(db)
	if err != nil {
		t.Fatal(err)
	}
	replay(f3)
	s3, _ := f3.SnapshotState()
	if !sameOwnership(s1, s3) {
		t.Fatalf("unindexed replay changed state:\n%+v\n%+v", s1, s3)
	}

	// Snapshots carry the index; a restore takes it.
	snap, err := f3.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	f4, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f4.Close() }()
	if err := f4.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if f4.AppliedIndex() != uint64(len(log)+1) {
		t.Fatalf("restored applied = %d", f4.AppliedIndex())
	}
	replay(f4)
	s4, _ := f4.SnapshotState()
	if !sameOwnership(s1, s4) {
		t.Fatalf("replay after restore changed state")
	}
}

// A refused condition leaves no partial writes behind and still counts as applied.
func TestClusterFSM_RefusalRollsBackAndAdvancesIndex(t *testing.T) {
	t.Parallel()
	f, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	raw, _ := json.Marshal(ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-a", Name: "alpha", Node: "solo"}))
	if err := f.ApplyIndexed(2, raw); err != nil {
		t.Fatal(err)
	}
	c := ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-b", Name: "alpha", Node: "solo"})
	c.RequestID = "r1"
	raw, _ = json.Marshal(c)
	if err := f.ApplyIndexed(3, raw); err != nil {
		t.Fatalf("refusal returned as apply error: %v", err)
	}
	res, ok := f.Result("r1")
	if !ok {
		t.Fatal("no result")
	}
	wantCheck(t, res, CheckNameExists)
	if f.AppliedIndex() != 3 {
		t.Fatalf("applied = %d", f.AppliedIndex())
	}
	// A command that does not decode is the same on every node: it applies as nothing.
	if err := f.ApplyIndexed(4, []byte("{not json")); err != nil {
		t.Fatalf("undecodable command stopped the state machine: %v", err)
	}
	if f.AppliedIndex() != 4 || f.Stopped() != nil {
		t.Fatalf("applied = %d, stopped = %v", f.AppliedIndex(), f.Stopped())
	}
}

// A malformed payload, an unknown op or an invalid policy is the entry's recorded result
// (invalid); the state machine keeps applying later entries.
func TestClusterFSM_InvalidCommandsAreRecordedResults(t *testing.T) {
	t.Parallel()
	f, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	bad := []CoordinationCommand{
		{Op: OpUpsertVM, Key: "vm-x", Payload: json.RawMessage(`[1]`)},
		{Op: OpUpsertVM, Key: "vm-x"},
		{Op: OpUpsertDrive, Key: "d", Payload: json.RawMessage(`"x"`)},
		{Op: OpUpsertNetwork, Key: "n", Payload: json.RawMessage(`7`)},
		{Op: OpUpsertNode, NodeID: "n", Payload: json.RawMessage(`[1]`)},
		{Op: OpRegisterNode, NodeID: "n", Payload: json.RawMessage(`[1]`)},
		{Op: OpDeleteNode, NodeID: "n", Payload: json.RawMessage(`[1]`)},
		{Op: OpReserveVM, Payload: json.RawMessage(`[1]`)},
		{Op: OpUpsertAPIKey, Key: "k", Payload: json.RawMessage(`[1]`)},
		{Op: OpSetPolicy, Payload: json.RawMessage(`[1]`)},
		{Op: OpSetPolicy, Payload: json.RawMessage(`{}`)},
		{Op: "no_such_op"},
	}
	idx := uint64(1)
	for i, c := range bad {
		idx++
		c.RequestID = fmt.Sprintf("r%d", i)
		raw, _ := json.Marshal(c)
		if err := f.ApplyIndexed(idx, raw); err != nil {
			t.Fatalf("%s: apply error %v", c.Op, err)
		}
		res, ok := f.Result(c.RequestID)
		if !ok {
			t.Fatalf("%s: no result", c.Op)
		}
		wantCheck(t, res, CheckInvalid)
	}
	idx++
	ok, _ := json.Marshal(CoordinationCommand{Op: OpSetKV, Key: "a", Payload: json.RawMessage(`1`)})
	if err := f.ApplyIndexed(idx, ok); err != nil {
		t.Fatalf("entry after invalid ones: %v", err)
	}
	if f.AppliedIndex() != idx || f.Stopped() != nil {
		t.Fatalf("applied = %d, stopped = %v", f.AppliedIndex(), f.Stopped())
	}
	if s, _ := f.SnapshotState(); len(s.VMs) != 0 {
		t.Fatalf("invalid upsert_vm wrote %d records", len(s.VMs))
	}
}

// A malformed command committed through Raft must not stop the node or its restart.
func TestRaft_RestartWithMalformedCommandInLog(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "solo.db")
	n := openSolo(t, path, true)
	wantCheck(t, proposeChecked(t, n, CoordinationCommand{Op: OpUpsertVM, Key: "vm-x", Payload: json.RawMessage(`[1]`)}), CheckInvalid)
	if err := proposeChecked(t, n, CoordinationCommand{Op: OpSetKV, Key: "after", Payload: json.RawMessage(`1`)}); err != nil {
		t.Fatalf("entry after a malformed one: %v", err)
	}
	applied := n.ClusterFSM().AppliedIndex()
	_ = n.Close()

	r := openSolo(t, path, false)
	defer func() { _ = r.Close() }()
	if got := r.ClusterFSM().AppliedIndex(); got != applied {
		t.Fatalf("applied after restart = %d, want %d", got, applied)
	}
}

// A stopped state machine must not be snapshotted: compaction at lastApplied would drop the
// entries it never applied, and a restore would then skip them for good.
func TestRaft_StoppedStateMachineIsNotCompacted(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	n, err := NewRaftNode(RaftConfig{
		ID: "solo", Role: RoleVoter, Peers: []PeerConfig{{ID: "solo", Role: RoleVoter}},
		DBPath: filepath.Join(t.TempDir(), "solo.db"), UseClusterFSM: true,
		Transport: net.TransportFor("solo"), SnapshotInterval: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	net.Register(n)
	defer func() { _ = n.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if won, err := n.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	fsm := n.ClusterFSM()
	if _, err := fsm.db.Exec(`DROP TABLE cluster_kv`); err != nil {
		t.Fatal(err)
	}
	snapIdx := func() uint64 { n.mu.Lock(); defer n.mu.Unlock(); return n.lastSnapshotIdx }
	before := snapIdx()
	for i := range 6 {
		_, _ = n.Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: fmt.Sprintf("k%d", i), Payload: json.RawMessage(`1`)})
	}
	if fsm.Stopped() == nil {
		t.Fatal("state machine did not stop")
	}
	if err := n.CompactNow(); err != nil {
		t.Fatalf("CompactNow: %v", err)
	}
	if got := snapIdx(); got != before {
		t.Fatalf("snapshot index moved from %d to %d while stopped", before, got)
	}
	if _, err := fsm.Snapshot(); err == nil {
		t.Fatal("snapshot of a stopped state machine")
	}
}

// A snapshot whose state stops short of its index is refused.
func TestClusterFSM_RestoreRefusesSnapshotBehindItsIndex(t *testing.T) {
	t.Parallel()
	f, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ok, _ := json.Marshal(CoordinationCommand{Op: OpSetKV, Key: "a", Payload: json.RawMessage(`1`)})
	if err := f.ApplyIndexed(5, ok); err != nil {
		t.Fatal(err)
	}
	data, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RestoreIndexed(9, data); err == nil {
		t.Fatal("restored a snapshot at 9 holding state up to 5")
	}
	if err := f.RestoreIndexed(5, data); err != nil {
		t.Fatalf("restore at its own index: %v", err)
	}
	legacy, _ := json.Marshal(map[string]any{"kv": []any{}})
	if err := f.RestoreIndexed(9, legacy); err != nil {
		t.Fatalf("snapshot without an applied index: %v", err)
	}
}

// A database failure stops the state machine at that entry: later entries must not apply (and
// advance the index past it), so a restart replays from the failed entry.
func TestClusterFSM_FailedEntryStopsLaterEntries(t *testing.T) {
	t.Parallel()
	f, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ok, _ := json.Marshal(CoordinationCommand{Op: OpSetKV, Key: "a", Payload: json.RawMessage(`1`)})
	if err := f.ApplyIndexed(2, ok); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`DROP TABLE cluster_kv`); err != nil {
		t.Fatal(err)
	}
	if err := f.ApplyIndexed(3, ok); err == nil {
		t.Fatal("write to a dropped table must fail")
	}
	if err := f.ApplyIndexed(4, []byte(`{"op":"enqueue_job","job_id":"j"}`)); err == nil {
		t.Fatal("entry after a failed one applied")
	}
	if err := f.ApplyIndexed(5, nil); err == nil {
		t.Fatal("empty entry after a failed one advanced the index")
	}
	if f.AppliedIndex() != 2 {
		t.Fatalf("applied = %d, want 2", f.AppliedIndex())
	}
	if _, ok := f.Job("j"); ok {
		t.Fatal("job applied after the failure")
	}
}

func TestValidateSyncCommand(t *testing.T) {
	t.Parallel()
	for _, c := range []CoordinationCommand{
		{Op: OpUpsertVM, Key: "v", Payload: json.RawMessage(`[1]`)},
		{Op: OpUpsertVM, Key: "v"},
		{Op: OpReserveVM},
		{Op: OpUpsertDrive, Payload: json.RawMessage(`"x"`)},
		{Op: OpRegisterNode, Payload: json.RawMessage(`[1]`)},
		{Op: OpEnqueueJob},
	} {
		wantCheck(t, ValidateSyncCommand(c), CheckInvalid)
	}
	for _, c := range []CoordinationCommand{
		{Op: OpUpsertVM, Key: "v", Payload: json.RawMessage(`{"id":"v"}`)},
		{Op: OpUpsertNode, NodeID: "n"},
		{Op: OpDeleteVM, Key: "v"},
		{Op: OpSetKV, Key: "k", Payload: json.RawMessage(`1`)},
	} {
		if err := ValidateSyncCommand(c); err != nil {
			t.Fatalf("%s: %v", c.Op, err)
		}
	}
}

// Records take updated_at from the proposer's timestamp, so every node's tables match.
func TestClusterFSM_UpdatedAtComesFromTheEntry(t *testing.T) {
	t.Parallel()
	var snaps [2]ClusterStateSnapshot
	for i := range snaps {
		f, err := NewClusterFSM(nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(CoordinationCommand{Op: OpUpsertVM, Key: "vm-a", NodeID: "n1",
			Payload: json.RawMessage(`{"id":"vm-a","name":"alpha"}`), ProposedAt: 1700000000123})
		if err := f.ApplyIndexed(2, raw); err != nil {
			t.Fatal(err)
		}
		if snaps[i], err = f.SnapshotState(); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if len(snaps[i].VMs) != 1 || snaps[i].VMs[0].UpdatedAt != 1700000000123 {
			t.Fatalf("vm records = %+v, want updated_at from the entry", snaps[i].VMs)
		}
	}
	a, _ := json.Marshal(snaps[0])
	b, _ := json.Marshal(snaps[1])
	if string(a) != string(b) {
		t.Fatalf("snapshots differ:\n%s\n%s", a, b)
	}
}
