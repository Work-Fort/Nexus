// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"go.etcd.io/raft/v3/raftpb"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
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

func TestWitnessEnvAndParsePeers(t *testing.T) {
	t.Setenv("NEXUS_WITNESS_ID", "w-env")
	t.Setenv("NEXUS_WITNESS_TICK_MS", "250")
	if got := envOr("NEXUS_WITNESS_ID", "witness"); got != "w-env" {
		t.Fatalf("envOr = %q, want w-env", got)
	}
	if got := envOr("NEXUS_WITNESS_MISSING", "fallback"); got != "fallback" {
		t.Fatalf("envOr fallback = %q, want fallback", got)
	}
	if got := envIntOr("NEXUS_WITNESS_TICK_MS", 100); got != 250 {
		t.Fatalf("envIntOr = %d, want 250", got)
	}
	t.Setenv("NEXUS_WITNESS_TICK_MS", "-5")
	if got := envIntOr("NEXUS_WITNESS_TICK_MS", 100); got != 100 {
		t.Fatalf("envIntOr negative = %d, want 100", got)
	}

	peers, err := parsePeers("n1=http://10.0.0.1:8377/=voter,n2=http://10.0.0.2:8377")
	if err != nil {
		t.Fatalf("parsePeers: %v", err)
	}
	if len(peers) != 2 || peers[0].Addr != "http://10.0.0.1:8377" || peers[1].Role != consensus.RoleVoter {
		t.Fatalf("unexpected peers: %+v", peers)
	}

	nestedDir := filepath.Join(t.TempDir(), "sub", "witness")
	if _, _, err := newWitnessServer("w-dir", nestedDir, "n1=http://10.0.0.1:8377=voter"); err != nil {
		t.Fatalf("newWitnessServer nested dir: %v", err)
	}
}

func TestWitnessPeerTokenAuth(t *testing.T) {
	t.Parallel()

	const secret = "witness-peer-token-secret"
	node, handler, _, err := newWitnessServerWithAuth(
		"gw-witness",
		t.TempDir(),
		"n1=http://10.0.0.1:8377=voter,n2=http://10.0.0.2:8377=voter",
		auth.MTLSConfig{},
		secret,
	)
	if err != nil {
		t.Fatalf("newWitnessServerWithAuth: %v", err)
	}
	defer func() { _ = node.Close() }()

	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Health check stays unauthenticated.
	resp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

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

	// Unauthenticated Raft RPC must return 401.
	unauthResp, err := srv.Client().Post(srv.URL+"/v1/raft/msg", "application/json", bytes.NewReader(msgBytes))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/raft/msg status = %d, want 401", unauthResp.StatusCode)
	}

	// Wrong Bearer token must return 401.
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/raft/msg", bytes.NewReader(msgBytes))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	badResp, err := srv.Client().Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token /v1/raft/msg status = %d, want 401", badResp.StatusCode)
	}

	// Valid Bearer token succeeds with 204.
	goodReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/raft/msg", bytes.NewReader(msgBytes))
	goodReq.Header.Set("Content-Type", "application/json")
	goodReq.Header.Set("Authorization", "Bearer "+secret)
	goodResp, err := srv.Client().Do(goodReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusNoContent {
		t.Fatalf("valid token /v1/raft/msg status = %d, want 204", goodResp.StatusCode)
	}
}
