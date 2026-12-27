// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

func TestClusterVMForwarder_FSMAndProbeFallback(t *testing.T) {
	t.Parallel()

	fsm, err := consensus.NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	defer func() { _ = fsm.Close() }()

	applyVM := func(id, nodeID, name string) {
		payload, _ := json.Marshal(consensus.ClusterVMRecord{
			ID:     id,
			NodeID: nodeID,
			Name:   name,
			State:  "running",
		})
		cmd, _ := json.Marshal(consensus.CoordinationCommand{
			Op:      consensus.OpUpsertVM,
			Key:     id,
			NodeID:  nodeID,
			Payload: payload,
		})
		if err := fsm.Apply(cmd); err != nil {
			t.Fatalf("Apply OpUpsertVM: %v", err)
		}
	}
	applyVM("vm-id-1", "node-a", "on-self")
	applyVM("vm-id-2", "node-b", "on-peer-b")

	var peerCSawLoopHeader bool
	peerBSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer peerBSrv.Close()

	peerCSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vms/pre-sync-vm" {
			peerCSawLoopHeader = r.Header.Get(httpapi.HeaderForwardedBy) == "node-a"
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer peerCSrv.Close()

	pool := transport.NewEndpointPool(map[string][]string{
		"node-b": {peerBSrv.URL},
		"node-c": {peerCSrv.URL},
	})

	fwd := newClusterVMForwarder()
	fwd.SetFSMForTest("node-a", fsm)
	fwd.SetPool(pool)

	ctx := context.Background()

	// Self VM in FSM returns empty URL (handle locally).
	if got, err := fwd.ResolveVMPeerURL(ctx, "on-self"); err != nil || got != "" {
		t.Fatalf("ResolveVMPeerURL(on-self) = (%q, %v), want (\"\", nil)", got, err)
	}

	// Remote VM in FSM resolves directly by ID or name to node-b.
	if got, err := fwd.ResolveVMPeerURL(ctx, "on-peer-b"); err != nil || got != peerBSrv.URL {
		t.Fatalf("ResolveVMPeerURL(on-peer-b) = (%q, %v), want %q", got, err, peerBSrv.URL)
	}
	if got, err := fwd.ResolveVMPeerURL(ctx, "vm-id-2"); err != nil || got != peerBSrv.URL {
		t.Fatalf("ResolveVMPeerURL(vm-id-2) = (%q, %v), want %q", got, err, peerBSrv.URL)
	}

	// Missing from FSM falls back to probing peers with X-Nexus-Forwarded-By.
	if got, err := fwd.ResolveVMPeerURL(ctx, "pre-sync-vm"); err != nil || got != peerCSrv.URL || !peerCSawLoopHeader {
		t.Fatalf("ResolveVMPeerURL(pre-sync-vm) = (%q, %v, loopHdr=%v), want %q", got, err, peerCSawLoopHeader, peerCSrv.URL)
	}

	// Unknown everywhere returns empty URL without error.
	if got, err := fwd.ResolveVMPeerURL(ctx, "nonexistent"); err != nil || got != "" {
		t.Fatalf("ResolveVMPeerURL(nonexistent) = (%q, %v), want (\"\", nil)", got, err)
	}
}

func TestClusterVMForwarder_FetchPeerVMs(t *testing.T) {
	t.Parallel()

	var gotForwardedBy, gotQuery string
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotForwardedBy = r.Header.Get(httpapi.HeaderForwardedBy)
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"vm-peer-1","name":"peer-vm"}]`))
	}))
	defer peerSrv.Close()

	fwd := newClusterVMForwarder()
	fwd.SetFSMForTest("node-a", nil)
	fwd.SetPool(transport.NewEndpointPool(map[string][]string{"node-b": {peerSrv.URL}}))

	peers := fwd.Peers()
	if len(peers) != 1 || peers[0] != "node-b" {
		t.Fatalf("Peers() = %v, want [node-b]", peers)
	}

	body, status, err := fwd.FetchPeerVMs(context.Background(), "node-b", "tag=prod")
	if err != nil {
		t.Fatalf("FetchPeerVMs: %v", err)
	}
	if status != http.StatusOK || gotForwardedBy != "node-a" || gotQuery != "tag=prod" {
		t.Fatalf("unexpected response/headers: status=%d fwdBy=%q query=%q body=%s", status, gotForwardedBy, gotQuery, string(body))
	}
	if string(body) != `[{"id":"vm-peer-1","name":"peer-vm"}]` {
		t.Errorf("body = %s", string(body))
	}
}

func TestClusterVMForwarder_PeersExcludeSelfWitnessAndRemoved(t *testing.T) {
	t.Parallel()
	fsm, err := consensus.NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	defer func() { _ = fsm.Close() }()
	apply := func(op consensus.CoordinationOp, id string, payload any) {
		var raw []byte
		if payload != nil {
			raw, _ = json.Marshal(payload)
		}
		cmd, _ := json.Marshal(consensus.CoordinationCommand{Op: op, Key: id, NodeID: id, Payload: raw})
		if err := fsm.Apply(cmd); err != nil {
			t.Fatalf("Apply %s %s: %v", op, id, err)
		}
	}
	apply(consensus.OpUpsertNode, "node-a", consensus.ClusterNodeRecord{ID: "node-a", Role: consensus.RoleVoter})
	apply(consensus.OpUpsertNode, "node-b", consensus.ClusterNodeRecord{ID: "node-b", Role: consensus.RoleVoter})
	apply(consensus.OpUpsertNode, "laptop", consensus.ClusterNodeRecord{ID: "laptop", Role: consensus.RoleNonVoter, Ephemeral: true})
	apply(consensus.OpUpsertNode, "witness", consensus.ClusterNodeRecord{ID: "witness", Role: consensus.RoleWitness})
	apply(consensus.OpUpsertNode, "gone", consensus.ClusterNodeRecord{ID: "gone", Role: consensus.RoleVoter})
	apply(consensus.OpDeleteNode, "gone", nil)

	pool := transport.NewEndpointPool(map[string][]string{
		"node-a":  {"http://a.invalid"},
		"node-b":  {"http://b.invalid"},
		"laptop":  {"http://l.invalid"},
		"witness": {"http://w.invalid"},
		"gone":    {"http://g.invalid"},
		"unknown": {"http://u.invalid"},
	})
	fwd := newClusterVMForwarder()
	fwd.SetFSMForTest("node-a", fsm)
	fwd.SetPool(pool)

	got := fwd.Peers()
	slices.Sort(got)
	want := []string{"laptop", "node-b", "unknown"}
	if !slices.Equal(got, want) {
		t.Fatalf("Peers() = %v, want %v (no self, witness or removed node; ephemeral kept)", got, want)
	}

	// Without the directory, self is still left out.
	noFSM := newClusterVMForwarder()
	noFSM.SetFSMForTest("node-a", nil)
	noFSM.SetPool(pool)
	if slices.Contains(noFSM.Peers(), "node-a") {
		t.Fatalf("Peers() without FSM includes self: %v", noFSM.Peers())
	}
}

func TestClusterVMForwarder_ResolveVMOwner(t *testing.T) {
	t.Parallel()
	fsm, err := consensus.NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	defer func() { _ = fsm.Close() }()
	payload, _ := json.Marshal(consensus.ClusterVMRecord{ID: "vm-id-9", NodeID: "node-b", Name: "builder", State: "running"})
	cmd, _ := json.Marshal(consensus.CoordinationCommand{Op: consensus.OpUpsertVM, Key: "vm-id-9", NodeID: "node-b", Payload: payload})
	if err := fsm.Apply(cmd); err != nil {
		t.Fatalf("Apply OpUpsertVM: %v", err)
	}
	fwd := newClusterVMForwarder()
	if _, _, ok := fwd.ResolveVMOwner("builder"); ok {
		t.Fatal("ResolveVMOwner without FSM reported a record")
	}
	fwd.SetFSMForTest("node-a", fsm)
	for _, ref := range []string{"builder", "vm-id-9"} {
		id, owner, ok := fwd.ResolveVMOwner(ref)
		if !ok || id != "vm-id-9" || owner != "node-b" {
			t.Fatalf("ResolveVMOwner(%q) = (%q, %q, %v), want (vm-id-9, node-b, true)", ref, id, owner, ok)
		}
	}
	if _, _, ok := fwd.ResolveVMOwner("missing"); ok {
		t.Fatal("ResolveVMOwner(missing) reported a record")
	}
}
