// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSyncableOp_NodeSchedule(t *testing.T) {
	t.Parallel()
	for _, op := range []CoordinationOp{OpSetCordon, OpSetTaints} {
		if !SyncableOp(op) {
			t.Fatalf("SyncableOp(%s) = false", op)
		}
		if err := ValidateSyncCommand(CoordinationCommand{Op: op, NodeID: "n1"}); err != nil {
			t.Fatalf("ValidateSyncCommand(%s) = %v", op, err)
		}
		err := ValidateSyncCommand(CoordinationCommand{Op: op})
		var ce *ConflictError
		if !errors.As(err, &ce) || ce.Check != CheckInvalid {
			t.Fatalf("ValidateSyncCommand(%s, no node) = %v, want invalid", op, err)
		}
	}
}

type schedEvent struct {
	node     string
	cordoned bool
	taints   []string
}

type schedRecorder struct {
	mu     sync.Mutex
	events []schedEvent
}

func (r *schedRecorder) fn(node string, cordoned bool, taints []string) {
	r.mu.Lock()
	r.events = append(r.events, schedEvent{node, cordoned, taints})
	r.mu.Unlock()
}

func (r *schedRecorder) last(node string) (schedEvent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.events) - 1; i >= 0; i-- {
		if r.events[i].node == node {
			return r.events[i], true
		}
	}
	return schedEvent{}, false
}

func syncHandler(leader func() *RaftNode) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cmd CoordinationCommand
		if r.URL.Path != SyncPath || json.NewDecoder(r.Body).Decode(&cmd) != nil {
			http.NotFound(w, r)
			return
		}
		if err := ValidateSyncCommand(cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := leader().ProposeChecked(r.Context(), cmd); err != nil {
			var ce *ConflictError
			if errors.As(err, &ce) {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(ce)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
}

// A follower's cordon and taints are forwarded to the leader, replicate to every node, reach
// each node's schedule observer, and survive reopening the follower's SQLite ClusterFSM.
func TestProposeOrForward_NodeScheduleFromFollower(t *testing.T) {
	t.Parallel()
	var leaderNode atomic.Pointer[RaftNode]
	srv := httptest.NewServer(syncHandler(leaderNode.Load))
	defer srv.Close()

	net := NewInMemNetwork()
	peers := []PeerConfig{{ID: "a", Role: RoleVoter, Addr: srv.URL}, {ID: "b", Role: RoleVoter}, {ID: "c", Role: RoleVoter}}
	dir := t.TempDir()
	nodes := map[string]*RaftNode{}
	recs := map[string]*schedRecorder{}
	for _, p := range peers {
		n, err := NewRaftNode(RaftConfig{ID: p.ID, Role: RoleVoter, Peers: peers,
			DBPath: filepath.Join(dir, p.ID+".db"), Transport: net.TransportFor(p.ID), UseClusterFSM: true})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", p.ID, err)
		}
		net.Register(n)
		nodes[p.ID] = n
		recs[p.ID] = &schedRecorder{}
		n.SetNodeScheduleObserver(recs[p.ID].fn)
	}
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	leaderNode.Store(nodes["a"])
	if won, err := nodes["a"].StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	b := nodes["b"]
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, addr, _ := b.LeaderAddr(); addr != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follower never learned the leader address")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := b.ProposeOrForward(ctx, srv.Client(), CoordinationCommand{Op: OpSetCordon, NodeID: "b", Cordoned: true}); err != nil {
		t.Fatalf("forward cordon: %v", err)
	}
	if err := b.ProposeOrForward(ctx, srv.Client(), CoordinationCommand{Op: OpSetTaints, NodeID: "b", Taints: []string{"gpu=busy:NoSchedule"}}); err != nil {
		t.Fatalf("forward taints: %v", err)
	}
	for id, n := range nodes {
		for {
			c, taints, ok := n.NodeSchedule("b")
			ev, seen := recs[id].last("b")
			if ok && c && len(taints) == 1 && seen && ev.cordoned && len(ev.taints) == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("node %s schedule for b = (%v, %v, %v), observer %+v", id, c, taints, ok, ev)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// reopen b's ClusterFSM over the same database: the state is still there
	path := filepath.Join(dir, "b.db")
	_ = b.Close()
	delete(nodes, "b")
	reopened, err := NewRaftNode(RaftConfig{ID: "b", Role: RoleVoter, Peers: peers, DBPath: path, Transport: NewInMemNetwork().TransportFor("b"), UseClusterFSM: true})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if c, taints, ok := reopened.NodeSchedule("b"); !ok || !c || len(taints) != 1 || taints[0] != "gpu=busy:NoSchedule" {
		t.Fatalf("after reopen = (%v, %v, %v)", c, taints, ok)
	}
}

// OpSetCordon/OpSetTaints record results for ProposeChecked and tell the observer; a
// snapshot restore tells it about every restored node.
func TestClusterFSM_NodeScheduleObserver(t *testing.T) {
	t.Parallel()
	n := openSolo(t, filepath.Join(t.TempDir(), "solo.db"), true)
	defer func() { _ = n.Close() }()
	rec := &schedRecorder{}
	n.ClusterFSM().SetNodeScheduleObserver(rec.fn)
	if err := proposeChecked(t, n, CoordinationCommand{Op: OpSetCordon, NodeID: "x", Cordoned: true, RequestID: NewRequestID()}); err != nil {
		t.Fatalf("ProposeChecked cordon: %v", err)
	}
	if ev, ok := rec.last("x"); !ok || !ev.cordoned {
		t.Fatalf("observer after cordon = %+v, %v", ev, ok)
	}
	if err := proposeChecked(t, n, CoordinationCommand{Op: OpSetTaints, NodeID: "x", Taints: []string{"k:NoExecute"}, RequestID: NewRequestID()}); err != nil {
		t.Fatalf("ProposeChecked taints: %v", err)
	}
	if ev, ok := rec.last("x"); !ok || !ev.cordoned || len(ev.taints) != 1 {
		t.Fatalf("observer after taints = %+v, %v", ev, ok)
	}

	snap, err := n.ClusterFSM().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	other, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	restored := &schedRecorder{}
	other.SetNodeScheduleObserver(restored.fn)
	if err := other.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if ev, ok := restored.last("x"); !ok || !ev.cordoned || len(ev.taints) != 1 || ev.taints[0] != "k:NoExecute" {
		t.Fatalf("observer after restore = %+v, %v", ev, ok)
	}
}
