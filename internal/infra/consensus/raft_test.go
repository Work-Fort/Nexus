// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestRaft_ElectionFailoverWithWitnessAndLogReplication(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	peers := []PeerConfig{
		{ID: "node1", Role: RoleVoter},
		{ID: "node2", Role: RoleVoter},
		{ID: "witness", Role: RoleWitness},
		{ID: "laptop1", Role: RoleNonVoter},
	}

	tmpDir := t.TempDir()
	var mu sync.Mutex
	events := map[string][]bool{}
	mkNode := func(id string, role NodeRole) *RaftNode {
		node, err := NewRaftNode(RaftConfig{
			ID:        id,
			Role:      role,
			Peers:     peers,
			StatePath: filepath.Join(tmpDir, id+"-raft.json"),
			Transport: net.TransportFor(id),
			OnLeadershipChange: func(isLeader bool) {
				mu.Lock()
				events[id] = append(events[id], isLeader)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		net.Register(node)
		return node
	}

	n1 := mkNode("node1", RoleVoter)
	n2 := mkNode("node2", RoleVoter)
	wit := mkNode("witness", RoleWitness)
	lap := mkNode("laptop1", RoleNonVoter)

	ctx := context.Background()

	// Witness and non-voter must never become leader.
	if _, err := wit.StartElection(ctx); !errors.Is(err, ErrIneligibleLeader) {
		t.Fatalf("witness StartElection err = %v, want ErrIneligibleLeader", err)
	}
	if _, err := lap.StartElection(ctx); !errors.Is(err, ErrIneligibleLeader) {
		t.Fatalf("non-voter StartElection err = %v, want ErrIneligibleLeader", err)
	}

	// Elect node1 cleanly across PreVote+Vote quorum (node1 + node2 + witness).
	won, err := n1.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("node1 StartElection = (%v, %v), want true", won, err)
	}

	// Propose coordination mutations on leader and verify replication to survivors + learner.
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "job-1"}); err != nil {
		t.Fatalf("Propose enqueue: %v", err)
	}
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpAssignJob, JobID: "job-1", NodeID: "node2"}); err != nil {
		t.Fatalf("Propose assign: %v", err)
	}
	for _, node := range []*RaftNode{n1, n2, wit, lap} {
		rec, ok := node.FSM().Job("job-1")
		if !ok || rec.Status != "assigned" || rec.AssignedNode != "node2" {
			t.Errorf("node %s FSM job-1 = (%+v, %v), want assigned->node2", node.ID(), rec, ok)
		}
	}

	// Partition node1 and advance logical election ticks so CheckQuorum leader lease expires:
	// node2 + witness then form quorum (2 of 3 voters/witnesses) and elect node2 cleanly.
	net.Isolate("node1")
	for range 20 {
		n2.Tick(ctx)
		wit.Tick(ctx)
	}
	_, isLeader2, _, _ := n2.Status()
	if !isLeader2 {
		won2, err := n2.StartElection(ctx)
		if err != nil || !won2 {
			t.Fatalf("node2 StartElection during node1 partition = (%v, %v), want true", won2, err)
		}
	}
	// Witness must never promote itself even after ticks.
	if _, witLeader, _, _ := wit.Status(); witLeader {
		t.Fatal("witness node must never become leader")
	}
	if _, err := n2.Propose(ctx, CoordinationCommand{Op: OpCompleteJob, JobID: "job-1", Status: "done"}); err != nil {
		t.Fatalf("node2 Propose complete: %v", err)
	}
	if rec, _ := wit.FSM().Job("job-1"); rec.Status != "done" {
		t.Errorf("witness FSM after failover = %+v, want done", rec)
	}
	// Partitioned node1 cannot commit without quorum.
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "split-brain-job"}); err == nil {
		t.Fatal("partitioned node1 must fail Propose without quorum")
	}
}
