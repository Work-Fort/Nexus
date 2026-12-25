// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/raft/v3/raftpb"
)

// dropAppendsTo drops log replication (MsgApp, MsgSnap) to one peer while heartbeats still
// reach it, so the peer hears from the leader but falls behind on committed entries.
type dropAppendsTo struct {
	inner RaftTransport
	to    string
	on    *atomic.Bool
}

func (d dropAppendsTo) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	if d.on.Load() && peer.ID == d.to && (msg.GetType() == raftpb.MsgApp || msg.GetType() == raftpb.MsgSnap) {
		return nil
	}
	return d.inner.Send(ctx, peer, msg)
}

// A follower's commit index from heartbeats is clamped to what it has replicated, so a lagging
// follower can see applied >= commit while the leader has committed more. AwaitCaughtUp must
// confirm the leader's commit index (read index) and refuse until those entries are applied.
func TestRaft_AwaitCaughtUpUsesLeaderCommitNotClampedHeartbeat(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	peers := []PeerConfig{{ID: "lead", Role: RoleVoter}, {ID: "f1", Role: RoleVoter}, {ID: "lag", Role: RoleVoter}}
	var dropping atomic.Bool
	dir := t.TempDir()
	mk := func(id string) *RaftNode {
		n, err := NewRaftNode(RaftConfig{
			ID: id, Role: RoleVoter, Peers: peers, DBPath: filepath.Join(dir, id+".db"),
			Transport: dropAppendsTo{inner: net.TransportFor(id), to: "lag", on: &dropping},
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		net.Register(n)
		return n
	}
	lead, f1, lag := mk("lead"), mk("f1"), mk("lag")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if won, err := lead.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	if _, err := lead.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "a"}); err != nil {
		t.Fatalf("Propose a: %v", err)
	}
	tick := func() {
		for _, n := range []*RaftNode{lead, f1, lag} {
			n.Tick(ctx)
		}
	}
	tick()
	if !lag.AwaitCaughtUp(ctx, 2*time.Second) {
		t.Fatal("lag not caught up while fully connected")
	}

	dropping.Store(true)
	if _, err := lead.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "b"}); err != nil {
		t.Fatalf("Propose b: %v", err)
	}
	tick()
	if _, ok := lag.FSM().Job("b"); ok {
		t.Fatal("lag applied b although appends to it are dropped")
	}
	// the window: heartbeats keep lag's known commit at what it holds, so the local check passes
	if !lag.CaughtUp() {
		t.Log("lag's local check already refuses; the read-index path is still asserted below")
	}
	if lag.AwaitCaughtUp(ctx, 300*time.Millisecond) {
		t.Fatal("AwaitCaughtUp = true on a follower missing committed entries")
	}

	dropping.Store(false)
	deadline := time.Now().Add(10 * time.Second) // hang guard, not a timing claim
	for !lag.AwaitCaughtUp(ctx, 200*time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("lag never caught up after appends resumed")
		}
		tick()
	}
	if _, ok := lag.FSM().Job("b"); !ok {
		t.Fatal("caught-up lag has not applied b")
	}
}
