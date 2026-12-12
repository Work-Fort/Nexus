// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"testing"
)

func TestClusterFSM_ResolveVM(t *testing.T) {
	t.Parallel()

	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	defer func() { _ = fsm.Close() }()

	applyVM := func(rec ClusterVMRecord) {
		t.Helper()
		payload, _ := json.Marshal(rec)
		cmd, _ := json.Marshal(CoordinationCommand{
			Op:      OpUpsertVM,
			Key:     rec.ID,
			NodeID:  rec.NodeID,
			Payload: payload,
		})
		if err := fsm.Apply(cmd); err != nil {
			t.Fatalf("Apply OpUpsertVM: %v", err)
		}
	}

	applyVM(ClusterVMRecord{ID: "vm-001", NodeID: "node-a", Name: "alpha", State: "running"})
	applyVM(ClusterVMRecord{ID: "vm-002", NodeID: "node-b", Name: "beta", State: "running"})

	byID, ok, err := fsm.ResolveVM("vm-002")
	if err != nil || !ok || byID.NodeID != "node-b" || byID.Name != "beta" {
		t.Fatalf("ResolveVM by ID = (%+v, ok=%v, err=%v)", byID, ok, err)
	}
	byName, ok, err := fsm.ResolveVM("alpha")
	if err != nil || !ok || byName.ID != "vm-001" || byName.NodeID != "node-a" {
		t.Fatalf("ResolveVM by name = (%+v, ok=%v, err=%v)", byName, ok, err)
	}
	if _, ok, err := fsm.ResolveVM("missing"); err != nil || ok {
		t.Fatalf("ResolveVM missing = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
}
