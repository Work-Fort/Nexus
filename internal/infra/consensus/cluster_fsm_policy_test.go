// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func setPolicyCmd(t *testing.T, raw string, expected *int64) []byte {
	t.Helper()
	payload, err := json.Marshal(SetPolicyPayload{
		RawPolicy: raw, SHA256: "sha-" + raw, UpdatedBy: "admin", Comment: "c", CreatedAt: "2026-12-19T00:00:00Z",
		ExpectedRevision: expected,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(CoordinationCommand{Op: OpSetPolicy, Payload: payload})
	return b
}

func i64(v int64) *int64 { return &v }

func TestClusterFSM_SetPolicyRevisionsConflictAndObserver(t *testing.T) {
	t.Parallel()
	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsm.Close() }()

	var mu sync.Mutex
	var seen []int64
	fsm.SetPolicyObserver(func(rev ClusterPolicyRevision, ok bool) {
		// the observer may read the FSM (the lock is released)
		if _, _, err := fsm.ActivePolicy(); err != nil {
			t.Errorf("ActivePolicy in observer: %v", err)
		}
		mu.Lock()
		if ok {
			seen = append(seen, rev.Revision)
		}
		mu.Unlock()
	})

	if _, ok, _ := fsm.ActivePolicy(); ok {
		t.Fatal("empty FSM must have no active policy")
	}
	if err := fsm.Apply(setPolicyCmd(t, "p1", i64(0))); err != nil {
		t.Fatalf("apply first: %v", err)
	}
	if err := fsm.Apply(setPolicyCmd(t, "p2", nil)); err != nil {
		t.Fatalf("apply second: %v", err)
	}
	// stale expected revision is rejected without writing
	var stale CoordinationCommand
	if err := json.Unmarshal(setPolicyCmd(t, "p3", i64(1)), &stale); err != nil {
		t.Fatal(err)
	}
	if err := applyResult(t, fsm, stale); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("stale apply err = %v, want conflict", err)
	}
	active, ok, err := fsm.ActivePolicy()
	if err != nil || !ok || active.Revision != 2 || active.RawPolicy != "p2" {
		t.Fatalf("active = %+v ok=%v err=%v", active, ok, err)
	}
	list, err := fsm.ListPolicyRevisions()
	if err != nil || len(list) != 2 || list[0].Revision != 2 || list[0].RawPolicy != "" {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	old, ok, err := fsm.PolicyRevision(1)
	if err != nil || !ok || old.RawPolicy != "p1" {
		t.Fatalf("revision 1 = %+v ok=%v err=%v", old, ok, err)
	}
	mu.Lock()
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("observer saw %v, want [1 2]", seen)
	}
	mu.Unlock()

	// Snapshot/Restore converges a fresh peer onto the exact active revision and notifies it.
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	var restored ClusterPolicyRevision
	var restoredOK bool
	peer.SetPolicyObserver(func(rev ClusterPolicyRevision, ok bool) { restored, restoredOK = rev, ok })
	if err := peer.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !restoredOK || restored.Revision != 2 || restored.RawPolicy != "p2" || restored.SHA256 != "sha-p2" {
		t.Fatalf("restored observer = %+v ok=%v", restored, restoredOK)
	}
	if got, _ := peer.ListPolicyRevisions(); len(got) != 2 {
		t.Fatalf("peer revisions = %+v", got)
	}
	// determinism: snapshots of equal state are byte-identical
	snap2, _ := peer.Snapshot()
	if string(snap) != string(snap2) {
		t.Fatalf("snapshots differ:\n%s\n%s", snap, snap2)
	}
	// restoring a snapshot without policy clears it and tells the observer
	empty, _ := NewClusterFSM(nil)
	defer func() { _ = empty.Close() }()
	emptySnap, _ := empty.Snapshot()
	if err := peer.Restore(emptySnap); err != nil {
		t.Fatal(err)
	}
	if restoredOK {
		t.Fatal("observer must report no policy after restoring an empty snapshot")
	}
}

func TestRaft_SetPolicyReplicatesToFollowers(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	peers := []PeerConfig{{ID: "a", Role: RoleVoter}, {ID: "b", Role: RoleVoter}, {ID: "c", Role: RoleVoter}}
	nodes := map[string]*RaftNode{}
	var mu sync.Mutex
	observed := map[string]int64{}
	for _, p := range peers {
		n, err := NewRaftNode(RaftConfig{ID: p.ID, Role: p.Role, Peers: peers, Transport: net.TransportFor(p.ID), UseClusterFSM: true})
		if err != nil {
			t.Fatalf("NewRaftNode %s: %v", p.ID, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		id := p.ID
		n.ClusterFSM().SetPolicyObserver(func(rev ClusterPolicyRevision, ok bool) {
			mu.Lock()
			observed[id] = rev.Revision
			mu.Unlock()
		})
		net.Register(n)
		nodes[p.ID] = n
	}
	ctx := context.Background()
	if won, err := nodes["a"].StartElection(ctx); err != nil || !won {
		t.Fatalf("election = %v %v", won, err)
	}
	payload, _ := json.Marshal(SetPolicyPayload{RawPolicy: "{}", SHA256: "x", UpdatedBy: "admin", CreatedAt: "t"})
	if _, err := nodes["a"].Propose(ctx, CoordinationCommand{Op: OpSetPolicy, Payload: payload}); err != nil {
		t.Fatalf("propose: %v", err)
	}
	// a follow-up proposal makes the leader's commit index reach followers
	if _, err := nodes["a"].Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: "k", Payload: json.RawMessage(`1`)}); err != nil {
		t.Fatalf("propose kv: %v", err)
	}
	for id, n := range nodes {
		rev, ok, err := n.ClusterFSM().ActivePolicy()
		if err != nil || !ok || rev.Revision != 1 {
			t.Errorf("node %s active = %+v ok=%v err=%v", id, rev, ok, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for id := range nodes {
		if observed[id] != 1 {
			t.Errorf("node %s observer revision = %d, want 1", id, observed[id])
		}
	}
}
