// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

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

	// Vote RPC works over HTTP.
	reqBody, _ := json.Marshal(consensus.VoteRequest{Term: 1, CandidateID: "n1"})
	vResp, err := srv.Client().Post(srv.URL+"/v1/raft/vote", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	var vr consensus.VoteResponse
	_ = json.NewDecoder(vResp.Body).Decode(&vr)
	_ = vResp.Body.Close()
	if !vr.VoteGranted || vr.Term != 1 {
		t.Fatalf("expected witness vote granted, got %+v", vr)
	}
}
