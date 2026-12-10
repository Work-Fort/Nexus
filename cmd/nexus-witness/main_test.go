// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.etcd.io/raft/v3/raftpb"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

func TestWitnessServer_VotesAndCannotLead(t *testing.T) {
	t.Parallel()
	node, handler, err := newWitnessServer("gw-witness", t.TempDir(), "n1=http://10.0.0.1:8377=voter,n2=http://10.0.0.2:8377=voter")
	if err != nil {
		t.Fatalf("newWitnessServer: %v", err)
	}
	if node.Role() != consensus.RoleWitness {
		t.Fatalf("role = %s, want witness", node.Role())
	}

	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Health endpoint confirms witness role and non-leader status.
	resp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || health["role"] != string(consensus.RoleWitness) || health["leader"] != false {
		t.Fatalf("unexpected witness health: %+v", health)
	}

	// Step a Raft heartbeat/Append message to witness over /v1/raft/msg cleanly.
	msgType := raftpb.MsgHeartbeat
	fromID := uint64(2)
	toID := node.RaftID()
	term := uint64(2)
	msgBytes, _ := json.Marshal(&raftpb.Message{
		Type: &msgType,
		From: &fromID,
		To:   &toID,
		Term: &term,
	})
	mResp, err := srv.Client().Post(srv.URL+"/v1/raft/msg", "application/json", bytes.NewReader(msgBytes))
	if err != nil {
		t.Fatal(err)
	}
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusNoContent {
		t.Fatalf("witness /v1/raft/msg status = %d, want 204", mResp.StatusCode)
	}
}
