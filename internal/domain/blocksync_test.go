// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"
)

func TestSyncBlockResourceValidate(t *testing.T) {
	valid := SyncBlockResource{
		Name:        "pgdata",
		Protocol:    "C",
		PrimaryNode: "node-a",
		Nodes: []SyncBlockNode{
			{Name: "node-a", Address: "10.88.0.1", Port: 7789, Device: "/dev/drbd0", Disk: "/dev/nvme0n1p3"},
			{Name: "node-b", Address: "10.88.0.2", Port: 7789, Device: "/dev/drbd0", Disk: "/dev/nvme0n1p3"},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid resource failed: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*SyncBlockResource)
	}{
		{"empty_name", func(r *SyncBlockResource) { r.Name = "" }},
		{"bad_protocol", func(r *SyncBlockResource) { r.Protocol = "X" }},
		{"single_node", func(r *SyncBlockResource) { r.Nodes = r.Nodes[:1] }},
		{"primary_missing", func(r *SyncBlockResource) { r.PrimaryNode = "node-c" }},
		{"duplicate_node", func(r *SyncBlockResource) { r.Nodes[1].Name = "node-a" }},
		{"ephemeral_primary", func(r *SyncBlockResource) { r.Nodes[0].Ephemeral = true }},
		{"ephemeral_replica", func(r *SyncBlockResource) { r.Nodes[1].Ephemeral = true }},
		{"missing_disk", func(r *SyncBlockResource) { r.Nodes[1].Disk = "" }},
		{"bad_port", func(r *SyncBlockResource) { r.Nodes[0].Port = 70000 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := valid
			cp.Nodes = append([]SyncBlockNode(nil), valid.Nodes...)
			tc.mod(&cp)
			err := cp.Validate()
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}
