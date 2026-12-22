// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func ownCmd(t testing.TB, op CoordinationOp, p OwnershipPayload) CoordinationCommand {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return CoordinationCommand{Op: op, Payload: raw}
}

// applyResult applies cmd and returns its outcome: the apply error, else the recorded result
// (a *ConflictError when a condition refused it).
func applyResult(t testing.TB, fsm *ClusterFSM, cmd CoordinationCommand) error {
	t.Helper()
	if cmd.RequestID == "" {
		cmd.RequestID = NewRequestID()
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := fsm.Apply(raw); err != nil {
		return err
	}
	res, ok := fsm.Result(cmd.RequestID)
	if !ok {
		t.Fatalf("no result recorded for %s", cmd.Op)
	}
	return res
}

func applyT(t testing.TB, fsm *ClusterFSM, cmd CoordinationCommand) error {
	t.Helper()
	return applyResult(t, fsm, cmd)
}

func checkOf(err error) string {
	var ce *ConflictError
	if errors.As(err, &ce) {
		return ce.Check
	}
	if err != nil {
		return "error:" + err.Error()
	}
	return ""
}

func TestReserveVM_NamesAreClusterUnique(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	if err := applyT(t, fsm, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-1", Name: "web", Node: "a"})); err != nil {
		t.Fatal(err)
	}
	vm, ok, _ := fsm.VM("vm-1")
	if !ok || vm.OwnerNode != "a" || vm.Epoch != 1 || vm.State != "creating" {
		t.Fatalf("reserved vm = %+v", vm)
	}
	// Another node, same name: refused with the existing VM's ID.
	err := applyT(t, fsm, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-2", Name: "web", Node: "b"}))
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Check != CheckNameExists || ce.VMID != "vm-1" {
		t.Fatalf("second reservation err = %v", err)
	}
	if _, ok, _ := fsm.VM("vm-2"); ok {
		t.Fatal("a refused reservation must write nothing")
	}
	// Repeating one's own reservation is harmless.
	if err := applyT(t, fsm, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-1", Name: "web", Node: "a"})); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	// The owner's copy updates the record without touching ownership.
	payload, _ := json.Marshal(ClusterVMRecord{ID: "vm-1", NodeID: "a", Name: "web", State: "running"})
	if err := applyT(t, fsm, CoordinationCommand{Op: OpUpsertVM, Key: "vm-1", NodeID: "a", Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if vm, _, _ := fsm.VM("vm-1"); vm.State != "running" || vm.Epoch != 1 || vm.OwnerNode != "a" {
		t.Fatalf("after upsert = %+v", vm)
	}
	// A non-owner's copy and delete are refused.
	payload, _ = json.Marshal(ClusterVMRecord{ID: "vm-1", NodeID: "b", Name: "web", State: "stopped"})
	if err := applyT(t, fsm, CoordinationCommand{Op: OpUpsertVM, Key: "vm-1", NodeID: "b", Payload: payload}); checkOf(err) != CheckNotOwner {
		t.Fatalf("non-owner upsert = %v", err)
	}
	if err := applyT(t, fsm, CoordinationCommand{Op: OpDeleteVM, Key: "vm-1", NodeID: "b"}); checkOf(err) != CheckNotOwner {
		t.Fatalf("non-owner delete = %v", err)
	}
	// Deleting releases the name.
	if err := applyT(t, fsm, CoordinationCommand{Op: OpDeleteVM, Key: "vm-1", NodeID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := applyT(t, fsm, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "vm-3", Name: "web", Node: "b"})); err != nil {
		t.Fatalf("name not released: %v", err)
	}
	if rec, ok, _ := fsm.ResolveVM("web"); !ok || rec.ID != "vm-3" {
		t.Fatalf("ResolveVM(web) = %+v %v", rec, ok)
	}
}

func TestUpsertVM_ClaimsLegacyRecords(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	// Two nodes had a VM with the same name before names were reserved.
	for _, r := range []ClusterVMRecord{{ID: "vm-a", NodeID: "a", Name: "db"}, {ID: "vm-b", NodeID: "b", Name: "db"}} {
		payload, _ := json.Marshal(r)
		if err := applyT(t, fsm, CoordinationCommand{Op: OpUpsertVM, Key: r.ID, NodeID: r.NodeID, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"vm-a", "vm-b"} {
		vm, _, _ := fsm.VM(id)
		if vm.Epoch != 1 || vm.OwnerNode != vm.NodeID {
			t.Fatalf("%s not claimed by its node: %+v", id, vm)
		}
	}
	if holder, _, _ := fsm.VMName("db"); holder != "vm-a" {
		t.Fatalf("name held by %q, want the first claim", holder)
	}
}

// model is the ownership specification the state machine is checked against.
type model struct {
	owner  string
	epoch  uint64
	moveID string
	moves  map[string]*modelMove
}

type modelMove struct {
	from, to string
	epoch    uint64
	decided  string
}

func (m *model) apply(op CoordinationOp, p OwnershipPayload) string {
	switch op {
	case OpBeginMove:
		if p.MoveID == "" || p.From == p.To {
			return CheckInvalid
		}
		if m.moveID == p.MoveID {
			if mv := m.moves[p.MoveID]; mv.from == p.From && mv.to == p.To && mv.epoch == p.Epoch {
				return ""
			}
		}
		if _, used := m.moves[p.MoveID]; used {
			return CheckMoveDecided
		}
		if m.owner != p.From {
			return CheckNotOwner
		}
		if m.epoch != p.Epoch {
			return CheckEpochMismatch
		}
		if m.moveID != "" {
			return CheckMoveOpen
		}
		m.moves[p.MoveID] = &modelMove{from: p.From, to: p.To, epoch: p.Epoch, decided: MoveUndecided}
		m.moveID = p.MoveID
		return ""
	case OpCommitMove, OpAbortMove:
		want := MoveCommitted
		if op == OpAbortMove {
			want = MoveAborted
		}
		mv, ok := m.moves[p.MoveID]
		if !ok {
			return CheckNotFound
		}
		if mv.decided == want {
			return ""
		}
		if mv.decided != MoveUndecided {
			return CheckMoveDecided
		}
		mv.decided = want
		if want == MoveCommitted {
			m.owner, m.epoch = mv.to, mv.epoch+1
		}
		m.moveID = ""
		return ""
	case OpForceOwner:
		if m.epoch != p.Epoch {
			return CheckEpochMismatch
		}
		if m.moveID != "" {
			m.moves[m.moveID].decided = MoveAborted
		}
		m.owner, m.epoch, m.moveID = p.Node, m.epoch+1, ""
		return ""
	}
	panic(op)
}

type ownStep struct {
	name string
	op   CoordinationOp
	// payload builds the command from the current owner epoch, so "current epoch" steps stay
	// current while stale ones keep the epoch they name.
	payload func(curEpoch uint64) OwnershipPayload
}

func ownershipAlphabet() []ownStep {
	cur := func(e uint64) uint64 { return e }
	one := func(uint64) uint64 { return 1 }
	begin := func(id, from, to string, ep func(uint64) uint64, tag string) ownStep {
		return ownStep{name: fmt.Sprintf("begin(%s %s>%s %s)", id, from, to, tag), op: OpBeginMove, payload: func(e uint64) OwnershipPayload {
			return OwnershipPayload{MoveID: id, VMID: "v", From: from, To: to, Epoch: ep(e), StartedAt: 1}
		}}
	}
	decide := func(op CoordinationOp, id string) ownStep {
		return ownStep{name: fmt.Sprintf("%s(%s)", op, id), op: op, payload: func(uint64) OwnershipPayload { return OwnershipPayload{MoveID: id} }}
	}
	force := func(node string, ep func(uint64) uint64, tag string) ownStep {
		return ownStep{name: fmt.Sprintf("force(%s %s)", node, tag), op: OpForceOwner, payload: func(e uint64) OwnershipPayload {
			return OwnershipPayload{VMID: "v", Node: node, Epoch: ep(e)}
		}}
	}
	return []ownStep{
		begin("m1", "a", "b", cur, "cur"),
		begin("m1", "a", "b", one, "e1"),
		begin("m2", "b", "c", cur, "cur"),
		begin("m3", "a", "c", cur, "cur"),
		decide(OpCommitMove, "m1"),
		decide(OpAbortMove, "m1"),
		decide(OpCommitMove, "m2"),
		decide(OpAbortMove, "m3"),
		force("c", cur, "cur"),
		force("b", one, "e1"),
	}
}

// Every sequence of up to four ownership commands, from a VM owned by a at epoch 1, gives the
// result and the state the model gives, and keeps the invariants: refusals change nothing, the
// owner changes only by commit or force and always raises the epoch, and a move is decided once.
func TestOwnership_EveryInterleavingMatchesTheModel(t *testing.T) {
	t.Parallel()
	alphabet := ownershipAlphabet()
	base := newTestFSM(t)
	if err := applyT(t, base, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "v", Name: "v", Node: "a"})); err != nil {
		t.Fatal(err)
	}
	initial, err := base.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	fsm := newTestFSM(t)

	const depth = 4
	seq := make([]int, 0, depth)
	sequences := 0
	var walk func()
	walk = func() {
		if len(seq) > 0 {
			sequences++
			runOwnershipSequence(t, fsm, initial, alphabet, seq)
		}
		if len(seq) == depth {
			return
		}
		for i := range alphabet {
			seq = append(seq, i)
			walk()
			seq = seq[:len(seq)-1]
		}
	}
	walk()
	if sequences < 10000 {
		t.Fatalf("only %d sequences ran", sequences)
	}
}

func runOwnershipSequence(t *testing.T, fsm *ClusterFSM, initial []byte, alphabet []ownStep, seq []int) {
	t.Helper()
	if err := fsm.Restore(initial); err != nil {
		t.Fatal(err)
	}
	m := &model{owner: "a", epoch: 1, moves: map[string]*modelMove{}}
	var names []string
	decidedOnce := map[string]string{}
	for _, idx := range seq {
		st := alphabet[idx]
		names = append(names, st.name)
		where := strings.Join(names, " → ")
		before, _, _ := fsm.VM("v")
		beforeSnap, _ := fsm.SnapshotState()
		p := st.payload(before.Epoch)
		p.VMID = "v"
		if st.op == OpCommitMove || st.op == OpAbortMove {
			p.VMID = ""
		}
		got := checkOf(applyT(t, fsm, ownCmd(t, st.op, p)))
		want := m.apply(st.op, p)
		if got != want {
			t.Fatalf("%s: result %q, model says %q", where, got, want)
		}
		after, _, _ := fsm.VM("v")
		if got != "" {
			afterSnap, _ := fsm.SnapshotState()
			a, _ := json.Marshal(afterSnap)
			b, _ := json.Marshal(beforeSnap)
			if string(a) != string(b) {
				t.Fatalf("%s: a refused command changed the state", where)
			}
		}
		if after.Owner() != m.owner || after.Epoch != m.epoch || after.MoveID != m.moveID {
			t.Fatalf("%s: vm = owner %s epoch %d move %q, model = %s %d %q", where, after.Owner(), after.Epoch, after.MoveID, m.owner, m.epoch, m.moveID)
		}
		if after.Owner() != before.Owner() {
			if st.op != OpCommitMove && st.op != OpForceOwner {
				t.Fatalf("%s: owner changed by %s", where, st.op)
			}
			if after.Epoch <= before.Epoch {
				t.Fatalf("%s: owner changed without raising the epoch", where)
			}
		}
		moves, _ := fsm.Moves("v")
		open := 0
		for _, mv := range moves {
			if mm := m.moves[mv.ID]; mm == nil || mm.decided != mv.Decided {
				t.Fatalf("%s: move %s decided %q, model %+v", where, mv.ID, mv.Decided, mm)
			}
			if mv.Decided == MoveUndecided {
				open++
				if after.MoveID != mv.ID {
					t.Fatalf("%s: undecided move %s not on the vm", where, mv.ID)
				}
			} else if prev, ok := decidedOnce[mv.ID]; ok && prev != mv.Decided {
				t.Fatalf("%s: move %s flipped from %s to %s", where, mv.ID, prev, mv.Decided)
			} else {
				decidedOnce[mv.ID] = mv.Decided
			}
		}
		if open > 1 || (open == 0 && after.MoveID != "") {
			t.Fatalf("%s: %d open moves, vm move %q", where, open, after.MoveID)
		}
	}
}

func TestOwnership_DeleteAndSnapshot(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(applyT(t, fsm, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "v", Name: "web", Node: "a"})))
	must(applyT(t, fsm, ownCmd(t, OpBeginMove, OwnershipPayload{MoveID: "m", VMID: "v", From: "a", To: "b", Epoch: 1})))
	if err := applyT(t, fsm, CoordinationCommand{Op: OpDeleteVM, Key: "v", NodeID: "a"}); checkOf(err) != CheckMoveOpen {
		t.Fatalf("delete during a move = %v", err)
	}
	must(applyT(t, fsm, ownCmd(t, OpCommitMove, OwnershipPayload{MoveID: "m"})))

	data, err := fsm.Snapshot()
	must(err)
	dst := newTestFSM(t)
	must(dst.Restore(data))
	vm, _, _ := dst.VM("v")
	mv, ok, _ := dst.Move("m")
	if vm.OwnerNode != "b" || vm.Epoch != 2 || !ok || mv.Decided != MoveCommitted {
		t.Fatalf("restored vm %+v move %+v", vm, mv)
	}
	if holder, _, _ := dst.VMName("web"); holder != "v" {
		t.Fatal("restored name reservation missing")
	}
	// The old owner can no longer delete; the new one can, and the move stays readable.
	if err := applyT(t, dst, CoordinationCommand{Op: OpDeleteVM, Key: "v", NodeID: "a"}); checkOf(err) != CheckNotOwner {
		t.Fatalf("old owner delete = %v", err)
	}
	must(applyT(t, dst, CoordinationCommand{Op: OpDeleteVM, Key: "v", NodeID: "b"}))
	if mv, ok, _ := dst.Move("m"); !ok || mv.Decided != MoveCommitted {
		t.Fatal("a deleted vm's moves must stay readable")
	}
}

// Commit and abort raced from both ends of a partition: exactly one wins and every member, the
// cut-off one included once it is back, reads the same decision.
func TestOwnership_CommitAbortRaceAcrossPartition(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	peers := []PeerConfig{{ID: "n1"}, {ID: "n2"}, {ID: "n3"}}
	mk := func(id string) *RaftNode {
		n, err := NewRaftNode(RaftConfig{ID: id, Role: RoleVoter, Peers: peers, Transport: net.TransportFor(id), UseClusterFSM: true})
		if err != nil {
			t.Fatal(err)
		}
		net.Register(n)
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	n1, n2, n3 := mk("n1"), mk("n2"), mk("n3")
	ctx := context.Background()
	if won, err := n1.StartElection(ctx); err != nil || !won {
		t.Fatalf("election: %v %v", won, err)
	}
	if err := n1.ProposeChecked(ctx, ownCmd(t, OpReserveVM, OwnershipPayload{VMID: "v", Name: "v", Node: "n2"})); err != nil {
		t.Fatal(err)
	}
	if err := n1.ProposeChecked(ctx, ownCmd(t, OpBeginMove, OwnershipPayload{MoveID: "m", VMID: "v", From: "n2", To: "n3", Epoch: 1})); err != nil {
		t.Fatal(err)
	}
	// The source (n2) is cut off; the destination's abort reaches the leader first.
	net.Isolate("n2")
	if err := n1.ProposeChecked(ctx, ownCmd(t, OpAbortMove, OwnershipPayload{MoveID: "m"})); err != nil {
		t.Fatalf("abort: %v", err)
	}
	// The source's commit, arriving later, loses.
	if err := n1.ProposeChecked(ctx, ownCmd(t, OpCommitMove, OwnershipPayload{MoveID: "m"})); checkOf(err) != CheckMoveDecided {
		t.Fatalf("late commit = %v, want move_decided", err)
	}
	// The cut-off source still sees the move undecided: it must not start or delete the VM.
	if mv, _, _ := n2.ClusterFSM().Move("m"); mv.Decided != MoveUndecided {
		t.Fatalf("partitioned source sees %q", mv.Decided)
	}
	net.Reconnect("n2")
	for range 3 {
		n1.Tick(ctx)
	}
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: "flush", Payload: json.RawMessage(`1`)}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*RaftNode{n1, n2, n3} {
		mv, _, _ := n.ClusterFSM().Move("m")
		vm, _, _ := n.ClusterFSM().VM("v")
		if mv.Decided != MoveAborted || vm.Owner() != "n2" || vm.Epoch != 1 || vm.MoveID != "" {
			t.Fatalf("%s: move %+v vm %+v", n.ID(), mv, vm)
		}
	}
}
