// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
