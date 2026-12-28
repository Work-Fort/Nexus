// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSyncableOp_Networks(t *testing.T) {
	t.Parallel()
	for _, op := range []CoordinationOp{OpUpsertNetwork, OpDeleteNetwork} {
		if !SyncableOp(op) {
			t.Fatalf("%s is not syncable", op)
		}
	}
}

func TestValidateSyncCommand_Networks(t *testing.T) {
	t.Parallel()
	for _, c := range []CoordinationCommand{
		{Op: OpUpsertNetwork, Key: "n"},
		{Op: OpUpsertNetwork, Key: "n", Payload: json.RawMessage(`"x"`)},
		{Op: OpDeleteNetwork},
	} {
		wantCheck(t, ValidateSyncCommand(c), CheckInvalid)
	}
	for _, c := range []CoordinationCommand{
		{Op: OpUpsertNetwork, Key: "n", Payload: json.RawMessage(`{"id":"n","node_id":"a"}`)},
		{Op: OpDeleteNetwork, Key: "n"},
	} {
		if err := ValidateSyncCommand(c); err != nil {
			t.Fatalf("%s: %v", c.Op, err)
		}
	}
}

// A follower forwards network upserts and deletes to the leader's SyncPath, which validates
// them like the daemon's sync handler and applies them to cluster_networks.
func TestForwardToLeader_NetworkUpsertAndDelete(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	n, err := NewRaftNode(RaftConfig{ID: "leader", Role: RoleVoter, Transport: net.TransportFor("leader"), UseClusterFSM: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	net.Register(n)
	ctx := context.Background()
	if won, err := n.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cmd CoordinationCommand
		if r.URL.Path != SyncPath || json.NewDecoder(r.Body).Decode(&cmd) != nil {
			http.NotFound(w, r)
			return
		}
		if !SyncableOp(cmd.Op) {
			http.Error(w, "unsupported cluster sync op", http.StatusBadRequest)
			return
		}
		if err := ValidateSyncCommand(cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := n.ProposeChecked(r.Context(), cmd); err != nil {
			var ce *ConflictError
			if errors.As(err, &ce) {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(ce)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	payload, _ := json.Marshal(ClusterNetworkRecord{ID: "net-1", NodeID: "follower", Name: "check", CIDR: "10.9.0.0/24"})
	up := CoordinationCommand{Op: OpUpsertNetwork, Key: "net-1", NodeID: "follower", Payload: payload, RequestID: NewRequestID()}
	if err := ForwardToLeader(ctx, srv.Client(), srv.URL, up); err != nil {
		t.Fatalf("forward upsert: %v", err)
	}
	rec, ok, err := n.ClusterFSM().GetNetwork("net-1")
	if err != nil || !ok || rec.NodeID != "follower" || rec.CIDR != "10.9.0.0/24" {
		t.Fatalf("network after upsert = %+v, %v, %v", rec, ok, err)
	}

	del := CoordinationCommand{Op: OpDeleteNetwork, Key: "net-1", RequestID: NewRequestID()}
	if err := ForwardToLeader(ctx, srv.Client(), srv.URL, del); err != nil {
		t.Fatalf("forward delete: %v", err)
	}
	if _, ok, err := n.ClusterFSM().GetNetwork("net-1"); err != nil || ok {
		t.Fatalf("network kept after delete: %v, %v", ok, err)
	}
}
