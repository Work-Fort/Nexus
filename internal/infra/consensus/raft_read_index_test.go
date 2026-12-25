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

// A node back from being offline hears heartbeats whose commit index the leader clamps to what
// the node holds, so its own check looks up to date while it misses committed entries. The
// read gate must keep it not caught up until it applied the leader's commit index.
func TestRaft_RestartedFollowerNotCaughtUpUntilLeaderCommitApplied(t *testing.T) {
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
	tick := func(nodes ...*RaftNode) {
		for _, n := range nodes {
			n.Tick(ctx)
		}
	}
	tick(lead, f1, lag)
	if !lag.AwaitCaughtUp(ctx, 2*time.Second) {
		t.Fatal("lag not caught up while fully connected")
	}

	// lag goes offline; the cluster commits b without it
	_ = lag.Close()
	net.Isolate("lag")
	if _, err := lead.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "b"}); err != nil {
		t.Fatalf("Propose b: %v", err)
	}

	// lag restarts: heartbeats reach it, appends do not
	dropping.Store(true)
	lag = mk("lag")
	net.Reconnect("lag")
	sawLeader := false
	for range 30 {
		tick(lead, f1, lag)
		if _, addr, _ := lag.LeaderAddr(); addr != "" || lag.rn.Status().Lead != 0 {
			sawLeader = true
		}
		if lag.CaughtUp() {
			t.Fatal("restarted lag reports caught up while missing committed entries")
		}
	}
	if !sawLeader {
		t.Fatal("restarted lag never heard from the leader")
	}
	if lag.AwaitCaughtUp(ctx, 300*time.Millisecond) {
		t.Fatal("AwaitCaughtUp = true on a restarted follower missing committed entries")
	}
	if _, ok := lag.FSM().Job("b"); ok {
		t.Fatal("lag applied b although appends to it are dropped")
	}

	dropping.Store(false)
	deadline := time.Now().Add(10 * time.Second) // hang guard, not a timing claim
	for !lag.AwaitCaughtUp(ctx, 200*time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("lag never caught up after appends resumed")
		}
		tick(lead, f1, lag)
	}
	if _, ok := lag.FSM().Job("b"); !ok {
		t.Fatal("caught-up lag has not applied b")
	}
}
