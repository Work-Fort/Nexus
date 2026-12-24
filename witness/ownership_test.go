// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

// swapHandler lets a test server start (and fix its address) before the node it serves exists.
type swapHandler struct{ h atomic.Value }

func (s *swapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, _ := s.h.Load().(http.Handler)
	if h == nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}

func tickEvery(ctx context.Context, n *consensus.RaftNode, d time.Duration) {
	go func() {
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n.Tick(ctx)
			}
		}
	}()
}

// hangGuard bounds a wait only against a hang, not as a timing claim: how long the leader
// and the witness take depends on the machine's load.
const hangGuard = time.Minute

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(hangGuard)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestWitnessAppliesOwnershipCommands proves the witness applies every VM ownership command a
// leader commits over the real HTTP Raft transport (register_node, reserve_vm, begin_move,
// commit_move, abort_move, force_owner), records none of them as refused, and starts again
// from its data directory by replaying them.
func TestWitnessAppliesOwnershipCommands(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	leaderH, witnessH := &swapHandler{}, &swapHandler{}
	leaderSrv := httptest.NewServer(leaderH)
	defer leaderSrv.Close()
	witnessSrv := httptest.NewServer(witnessH)
	defer witnessSrv.Close()

	witnessDir := t.TempDir()
	peers := "n1=" + leaderSrv.URL + "=voter"
	witness, wHandler, err := newWitnessServer("witness", witnessDir, peers)
	if err != nil {
		t.Fatalf("newWitnessServer: %v", err)
	}
	witnessClosed := false
	defer func() {
		if !witnessClosed {
			_ = witness.Close()
		}
	}()
	witnessH.h.Store(wHandler)

	leader, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:   "n1",
		Role: consensus.RoleVoter,
		Peers: []consensus.PeerConfig{
			{ID: "witness", Addr: witnessSrv.URL, Role: consensus.RoleWitness},
		},
		DBPath:        t.TempDir() + "/raft.db",
		UseClusterFSM: true,
		AsyncSend:     true,
		Transport:     &consensus.HTTPTransport{Client: &http.Client{Timeout: hangGuard}},
	})
	if err != nil {
		t.Fatalf("leader: %v", err)
	}
	defer func() { _ = leader.Close() }()
	leaderH.h.Store(leader.Handler())

	tickEvery(ctx, leader, 20*time.Millisecond)
	tickEvery(ctx, witness, 20*time.Millisecond)

	waitFor(t, "n1 to lead", func() bool {
		_, isLeader, _, _ := leader.Status()
		if isLeader {
			return true
		}
		_, _ = leader.StartElection(ctx)
		return false
	})

	type step struct {
		op      consensus.CoordinationOp
		payload any
	}
	own := func(p consensus.OwnershipPayload) any { return p }
	steps := []step{
		// Register the existing members under the Raft IDs they hold, as the directory keeper does,
		// then a new node, which must get an ID above every member's.
		{consensus.OpRegisterNode, consensus.RegisterNodePayload{Member: true, Node: consensus.ClusterNodeRecord{ID: "n1", RaftID: leader.RaftID(), Addr: leaderSrv.URL, Role: consensus.RoleVoter}}},
		{consensus.OpRegisterNode, consensus.RegisterNodePayload{Member: true, Node: consensus.ClusterNodeRecord{ID: "witness", RaftID: witness.RaftID(), Addr: witnessSrv.URL, Role: consensus.RoleWitness}}},
		{consensus.OpRegisterNode, consensus.RegisterNodePayload{Node: consensus.ClusterNodeRecord{ID: "n2", Addr: "http://127.0.0.1:1"}}},
		{consensus.OpReserveVM, own(consensus.OwnershipPayload{VMID: "vm-a", Name: "web", Node: "n1"})},
		{consensus.OpBeginMove, own(consensus.OwnershipPayload{MoveID: "mv-a", VMID: "vm-a", From: "n1", To: "n2", Epoch: 1, StartedAt: 1})},
		{consensus.OpCommitMove, own(consensus.OwnershipPayload{MoveID: "mv-a"})},
		{consensus.OpReserveVM, own(consensus.OwnershipPayload{VMID: "vm-b", Name: "db", Node: "n1"})},
		{consensus.OpBeginMove, own(consensus.OwnershipPayload{MoveID: "mv-b", VMID: "vm-b", From: "n1", To: "n2", Epoch: 1, StartedAt: 2})},
		{consensus.OpAbortMove, own(consensus.OwnershipPayload{MoveID: "mv-b"})},
		{consensus.OpForceOwner, own(consensus.OwnershipPayload{VMID: "vm-b", Node: "n2", Epoch: 1})},
	}

	wfsm := witness.ClusterFSM()
	for _, s := range steps {
		raw, err := json.Marshal(s.payload)
		if err != nil {
			t.Fatal(err)
		}
		cmd := consensus.CoordinationCommand{Op: s.op, Payload: raw, RequestID: consensus.NewRequestID()}
		pctx, pcancel := context.WithTimeout(ctx, hangGuard)
		err = leader.ProposeChecked(pctx, cmd)
		pcancel()
		if err != nil {
			t.Fatalf("leader %s: %v", s.op, err)
		}
		// The witness applies the same entry once the leader tells it the commit index. Its own
		// recorded result is nil: applied, not refused as a conflict or an invalid command.
		var res error
		waitFor(t, "witness to apply "+string(s.op), func() bool {
			r, ok := wfsm.Result(cmd.RequestID)
			res = r
			return ok
		})
		if res != nil {
			t.Fatalf("witness refused %s: %v", s.op, res)
		}
	}

	checkState := func(t *testing.T, fsm *consensus.ClusterFSM) {
		t.Helper()
		if rec, ok, err := fsm.Node("n2"); err != nil || !ok || rec.RaftID <= 2 {
			t.Fatalf("n2 = %+v ok=%v err=%v, want a raft id above both members'", rec, ok, err)
		}
		for _, id := range []string{"n1", "witness", "n2"} {
			if rec, ok, err := fsm.Node(id); err != nil || !ok || rec.RaftID == 0 {
				t.Fatalf("node %s = %+v ok=%v err=%v, want registered with a raft id", id, rec, ok, err)
			}
		}
		a, ok, err := fsm.VM("vm-a")
		if err != nil || !ok || a.Owner() != "n2" || a.Epoch != 2 || a.MoveID != "" {
			t.Fatalf("vm-a = %+v ok=%v err=%v, want owned by n2 at epoch 2 with no open move", a, ok, err)
		}
		b, ok, err := fsm.VM("vm-b")
		if err != nil || !ok || b.Owner() != "n2" || b.Epoch != 2 || b.MoveID != "" {
			t.Fatalf("vm-b = %+v ok=%v err=%v, want forced to n2 at epoch 2", b, ok, err)
		}
		for id, want := range map[string]string{"mv-a": consensus.MoveCommitted, "mv-b": consensus.MoveAborted} {
			m, ok, err := fsm.Move(id)
			if err != nil || !ok || m.Decided != want {
				t.Fatalf("move %s = %+v ok=%v err=%v, want decided %s", id, m, ok, err, want)
			}
		}
	}
	checkState(t, wfsm)

	// A restart replays the committed entries; it must start and keep the state.
	if err := witness.Close(); err != nil {
		t.Fatalf("close witness: %v", err)
	}
	witnessClosed = true
	restarted, _, err := newWitnessServer("witness", witnessDir, peers)
	if err != nil {
		t.Fatalf("witness restart: %v", err)
	}
	defer func() { _ = restarted.Close() }()
	checkState(t, restarted.ClusterFSM())
}
