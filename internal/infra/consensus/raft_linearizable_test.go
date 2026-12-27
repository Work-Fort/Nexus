// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newLinearizableCluster(t *testing.T) (*InMemNetwork, map[string]*RaftNode) {
	t.Helper()
	net := NewInMemNetwork()
	peers := []PeerConfig{{ID: "a", Role: RoleVoter}, {ID: "b", Role: RoleVoter}, {ID: "c", Role: RoleVoter}}
	dir := t.TempDir()
	nodes := map[string]*RaftNode{}
	for _, p := range peers {
		n, err := NewRaftNode(RaftConfig{ID: p.ID, Role: RoleVoter, Peers: peers,
			DBPath: filepath.Join(dir, p.ID+".db"), Transport: net.TransportFor(p.ID), UseClusterFSM: true})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", p.ID, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		net.Register(n)
		nodes[p.ID] = n
	}
	return net, nodes
}

// A linearizable read returns only after the local FSM applied the leader's commit index, on the
// leader and on a follower, so a write committed before the read is visible right after it.
func TestRaft_LinearizableReadWaitsForLocalApply(t *testing.T) {
	t.Parallel()
	_, nodes := newLinearizableCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := nodes["a"]
	if won, err := a.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	idx, err := a.Propose(ctx, CoordinationCommand{Op: OpUpsertNode, NodeID: "a",
		Payload: []byte(`{"id":"a","role":"voter"}`)})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	for _, id := range []string{"a", "b"} {
		n := nodes[id]
		done := make(chan struct{})
		var got uint64
		var rerr error
		go func() { got, rerr = n.LinearizableRead(ctx, 10*time.Second); close(done) }()
	wait:
		for {
			select {
			case <-done:
				break wait
			case <-time.After(10 * time.Millisecond):
				for _, m := range nodes {
					m.Tick(ctx)
				}
			}
		}
		if rerr != nil {
			t.Fatalf("%s: LinearizableRead: %v", id, rerr)
		}
		if got < idx {
			t.Fatalf("%s: read index %d before committed write %d", id, got, idx)
		}
		if _, ok, _ := n.ClusterFSM().Node("a"); !ok {
			t.Fatalf("%s: committed write not visible after linearizable read", id)
		}
	}
}

// Without a quorum the read cannot be confirmed and fails closed with ErrUnavailable.
func TestRaft_LinearizableReadFailsClosedOnQuorumLoss(t *testing.T) {
	t.Parallel()
	net, nodes := newLinearizableCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := nodes["a"]
	if won, err := a.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	net.Isolate("b")
	net.Isolate("c")
	_, err := a.LinearizableRead(ctx, 300*time.Millisecond)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("LinearizableRead without quorum = %v, want ErrUnavailable", err)
	}
	// A node with no known leader fails at once.
	if _, err := nodes["c"].LinearizableRead(ctx, 300*time.Millisecond); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("LinearizableRead on isolated follower = %v, want ErrUnavailable", err)
	}
}

// Every node, a witness included, records the ownership capability on start; recording is
// idempotent.
func TestRaft_RecordCapability(t *testing.T) {
	t.Parallel()
	_, nodes := newLinearizableCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := nodes["a"]
	if won, err := a.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	for range 2 {
		if err := a.RecordCapability(ctx, nil, RemoteDeviceOwnershipCapability); err != nil {
			t.Fatalf("RecordCapability: %v", err)
		}
	}
	if ok, err := a.ClusterFSM().NodeHasCapability("a", RemoteDeviceOwnershipCapability); err != nil || !ok {
		t.Fatalf("NodeHasCapability = (%v, %v)", ok, err)
	}
	if err := ValidateSyncCommand(CoordinationCommand{Op: OpRecordNodeCapability, NodeID: "w",
		Payload: []byte(`{"node_id":"w","capability":"remote-device-ownership-v1"}`)}); err != nil {
		t.Fatalf("capability recording is not forwardable to the leader: %v", err)
	}
}
