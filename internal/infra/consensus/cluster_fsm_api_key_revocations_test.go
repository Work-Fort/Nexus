// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"testing"
)

func revokeCmd(t *testing.T, id, at string) []byte {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"revoked_at": at})
	b, err := json.Marshal(CoordinationCommand{Op: OpRevokeAPIKey, Key: id, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A revocation of a key the replicated table does not hold (a pre-Raft key in one node's local
// store) is kept as a tombstone, survives a snapshot and restore, and reaches the observer both
// when it applies and when a snapshot restores.
func TestClusterFSM_APIKeyRevocationTombstones(t *testing.T) {
	t.Parallel()
	fsm1, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsm1.Close() }()

	var seen []ClusterAPIKeyRevocation
	fsm1.SetAPIKeyRevokeObserver(func(revs []ClusterAPIKeyRevocation) { seen = append(seen, revs...) })

	if err := fsm1.Apply(revokeCmd(t, "key-localonly", "2026-12-25T00:00:00Z")); err != nil {
		t.Fatalf("apply revoke: %v", err)
	}
	// a second revocation keeps the first time
	if err := fsm1.Apply(revokeCmd(t, "key-localonly", "2026-12-26T00:00:00Z")); err != nil {
		t.Fatalf("apply revoke again: %v", err)
	}
	rev, found, err := fsm1.APIKeyRevocation("key-localonly")
	if err != nil || !found || rev.RevokedAt != "2026-12-25T00:00:00Z" {
		t.Fatalf("APIKeyRevocation = %+v %v %v", rev, found, err)
	}
	if len(seen) != 2 || seen[0].ID != "key-localonly" {
		t.Fatalf("observer saw %+v", seen)
	}
	if _, found, _ := fsm1.APIKeyRevocation("key-other"); found {
		t.Fatal("unrevoked key has a tombstone")
	}

	snap, err := fsm1.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	fsm2, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsm2.Close() }()
	var restored []ClusterAPIKeyRevocation
	fsm2.SetAPIKeyRevokeObserver(func(revs []ClusterAPIKeyRevocation) { restored = append(restored, revs...) })
	if err := fsm2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if _, found, err := fsm2.APIKeyRevocation("key-localonly"); err != nil || !found {
		t.Fatalf("restored tombstone = %v %v", found, err)
	}
	if len(restored) != 1 || restored[0].ID != "key-localonly" {
		t.Fatalf("restore observer saw %+v", restored)
	}
}

// Snapshots from before tombstones existed still yield tombstones for their revoked keys.
func TestClusterFSM_RestoreLegacySnapshotDerivesTombstones(t *testing.T) {
	t.Parallel()
	legacy, _ := json.Marshal(map[string]any{
		"api_keys": []ClusterAPIKeyRecord{{
			ID: "key-old", Identity: "agent", Prefix: "nxk_", TokenHash: "aa",
			CreatedAt: "2026-12-01T00:00:00Z", ExpiresAt: "2027-12-01T00:00:00Z", RevokedAt: "2026-12-02T00:00:00Z",
		}},
	})
	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsm.Close() }()
	if err := fsm.Restore(legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := fsm.APIKeyRevocation("key-old"); err != nil || !found {
		t.Fatalf("derived tombstone = %v %v", found, err)
	}
}
