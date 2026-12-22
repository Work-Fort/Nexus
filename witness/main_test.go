// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestWitnessUpgradeFromLegacyV010JSON(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	peersRaw := "n1=http://10.0.0.1:8377=voter,n2=http://10.0.0.2:8377=voter,witness=http://10.0.0.3:8379=witness"

	// Simulate an untouched bootstrap raft-witness.db created by 0.6.0 before rollback.
	staleNode, _, _, err := newWitnessServerWithAuth("witness", dir, peersRaw, auth.MTLSConfig{}, "")
	if err != nil {
		t.Fatalf("seed bootstrap witness: %v", err)
	}
	if err := staleNode.Close(); err != nil {
		t.Fatalf("close bootstrap witness: %v", err)
	}

	entries := make([]*raftpb.Entry, 0, 44)
	entryType := raftpb.EntryNormal
	for idx := uint64(2); idx <= 45; idx++ {
		i := idx
		term := uint64(32)
		entries = append(entries, &raftpb.Entry{
			Term:  &term,
			Index: &i,
			Type:  &entryType,
		})
	}
	legacyBytes, err := json.Marshal(map[string]any{
		"hard_state": map[string]any{"term": 32, "vote": 1, "commit": 45},
		"conf_state": map[string]any{"voters": []uint64{1, 2, 3}},
		"entries":    entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "raft-witness-state.json"), legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	node, handler, _, err := newWitnessServerWithAuth("witness", dir, peersRaw, auth.MTLSConfig{}, "upgrade-secret")
	if err != nil {
		t.Fatalf("newWitnessServerWithAuth after legacy state: %v", err)
	}
	defer func() { _ = node.Close() }()

	srv := httptest.NewServer(handler)
	defer srv.Close()

	msgType := raftpb.MsgHeartbeat
	fromID := uint64(1)
	toID := node.RaftID()
	term := uint64(32)
	commit := uint64(45)
	msgBytes, _ := json.Marshal(&raftpb.Message{
		Type:   &msgType,
		From:   &fromID,
		To:     &toID,
		Term:   &term,
		Commit: &commit,
	})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/raft/msg", bytes.NewReader(msgBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer upgrade-secret")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("/v1/raft/msg status = %d, want 204", resp.StatusCode)
	}

	hResp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK || health["term"] != float64(32) || health["commit_index"] != float64(45) {
		t.Fatalf("unexpected /healthz: status=%d body=%+v", hResp.StatusCode, health)
	}
}

func TestParsePeersRaftID(t *testing.T) {
	t.Parallel()
	peers, err := parsePeers("n1=http://192.0.2.1:8377=voter=1,w=http://192.0.2.9:8377=witness=7,n3=http://192.0.2.3:8377")
	if err != nil {
		t.Fatalf("parsePeers: %v", err)
	}
	if peers[0].RaftID != 1 || peers[1].RaftID != 7 || peers[1].Role != consensus.RoleWitness || peers[2].RaftID != 0 {
		t.Fatalf("unexpected peers: %+v", peers)
	}
	// An empty role keeps the default and still takes the raft id.
	peers, err = parsePeers("n1=http://192.0.2.1:8377==4")
	if err != nil || peers[0].Role != consensus.RoleVoter || peers[0].RaftID != 4 {
		t.Fatalf("empty role = %+v, %v", peers, err)
	}
	for _, bad := range []string{
		"n1=http://192.0.2.1:8377=voter=1,n2=http://192.0.2.2:8377=voter=1",
		"n1=http://192.0.2.1:8377=voter=x",
		"n1=http://192.0.2.1:8377=voter=0",
		"n1=http://192.0.2.1:8377=voter=1=extra",
	} {
		if _, err := parsePeers(bad); err == nil {
			t.Errorf("parsePeers(%q) accepted", bad)
		}
	}
}

func TestWitnessMetricsEndpoint(t *testing.T) {
	t.Parallel()
	node, handler, err := newWitnessServer("gw-witness", t.TempDir(), "n1=http://10.0.0.1:8377=voter,n2=http://10.0.0.2:8377=voter")
	if err != nil {
		t.Fatalf("newWitnessServer: %v", err)
	}
	defer func() { _ = node.Close() }()
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", resp.StatusCode)
	}
	for _, want := range []string{"nexus_raft_term ", `nexus_raft_peers_total{role="witness"} 1`, `nexus_raft_peers_total{role="voter"} 2`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("/metrics missing %q:\n%s", want, body)
		}
	}
}

func TestWitnessMetricsRequiresPeerToken(t *testing.T) {
	t.Parallel()
	const secret = "witness-metrics-token"
	node, handler, _, err := newWitnessServerWithAuth("gw-witness", t.TempDir(),
		"n1=http://10.0.0.1:8377=voter", auth.MTLSConfig{}, secret)
	if err != nil {
		t.Fatalf("newWitnessServerWithAuth: %v", err)
	}
	defer func() { _ = node.Close() }()
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /metrics status = %d, want 401", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "nexus_raft_term ") {
		t.Fatalf("authenticated /metrics = %d:\n%s", resp.StatusCode, body)
	}
}
