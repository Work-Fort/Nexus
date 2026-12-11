// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClusterFSM_APIKeysAndSnapshot(t *testing.T) {
	t.Parallel()

	fsm1, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM fsm1: %v", err)
	}
	defer func() { _ = fsm1.Close() }()

	rec := ClusterAPIKeyRecord{
		ID:        "key-abc123",
		Identity:  "agent-builder",
		Prefix:    "nxk_",
		TokenHash: "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
		CreatedAt: "2026-12-11T18:00:00Z",
		ExpiresAt: "2027-01-10T18:00:00Z",
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	cmdUpsert, _ := json.Marshal(CoordinationCommand{
		Op:      OpUpsertAPIKey,
		Key:     rec.ID,
		Payload: payload,
	})
	if err := fsm1.Apply(cmdUpsert); err != nil {
		t.Fatalf("Apply OpUpsertAPIKey: %v", err)
	}

	got, found, err := fsm1.GetAPIKeyByHash(rec.TokenHash)
	if err != nil || !found || got.Identity != "agent-builder" || got.RevokedAt != "" {
		t.Fatalf("GetAPIKeyByHash = (%+v, found=%v, err=%v)", got, found, err)
	}
	keys, err := fsm1.ListAPIKeys()
	if err != nil || len(keys) != 1 || keys[0].ID != rec.ID {
		t.Fatalf("ListAPIKeys = (%+v, err=%v)", keys, err)
	}

	// SnapshotState (exposed on /v1/cluster/state) must never include token_hash or API key rows.
	pubSnap, err := fsm1.SnapshotState()
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, _ := json.Marshal(pubSnap)
	if strings.Contains(string(pubRaw), rec.TokenHash) {
		t.Fatalf("SnapshotState exposed token hash: %s", string(pubRaw))
	}

	// Binary Raft Snapshot()/Restore() must replicate cluster_api_keys onto a peer FSM.
	snapBytes, err := fsm1.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	fsm2, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM fsm2: %v", err)
	}
	defer func() { _ = fsm2.Close() }()
	if err := fsm2.Restore(snapBytes); err != nil {
		t.Fatalf("Restore fsm2: %v", err)
	}
	got2, found2, err := fsm2.GetAPIKeyByHash(rec.TokenHash)
	if err != nil || !found2 || got2.ID != rec.ID {
		t.Fatalf("fsm2 GetAPIKeyByHash = (%+v, found=%v, err=%v)", got2, found2, err)
	}

	// OpRevokeAPIKey updates revoked_at.
	revPayload, _ := json.Marshal(map[string]string{"revoked_at": "2026-12-11T19:00:00Z"})
	cmdRevoke, _ := json.Marshal(CoordinationCommand{
		Op:      OpRevokeAPIKey,
		Key:     rec.ID,
		Payload: revPayload,
	})
	if err := fsm1.Apply(cmdRevoke); err != nil {
		t.Fatalf("Apply OpRevokeAPIKey: %v", err)
	}
	gotRev, foundRev, err := fsm1.GetAPIKeyByHash(rec.TokenHash)
	if err != nil || !foundRev || gotRev.RevokedAt != "2026-12-11T19:00:00Z" {
		t.Fatalf("GetAPIKeyByHash after revoke = (%+v, found=%v, err=%v)", gotRev, foundRev, err)
	}
}
