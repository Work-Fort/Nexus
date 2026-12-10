// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"strings"
)

// ReplicationTarget names one standby permanent node receiving incremental btrfs snapshots.
type ReplicationTarget struct {
	NodeName  string `json:"node_name"`
	Address   string `json:"address"`
	DestRoot  string `json:"dest_root"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
}

// ReplicationPolicy configures periodic snapshot + incremental `btrfs send/receive` replication
// across permanent nodes. Ephemeral nodes may never serve as primary or sole state holders.
type ReplicationPolicy struct {
	DriveID          string              `json:"drive_id"`
	PrimaryNode      string              `json:"primary_node"`
	PrimaryEphemeral bool                `json:"primary_ephemeral,omitempty"`
	Targets          []ReplicationTarget `json:"targets"`
	RetainSnapshots  int                 `json:"retain_snapshots,omitempty"`
}

// Validate enforces durability invariants: permanent primary and at least one permanent replica.
func (p ReplicationPolicy) Validate() error {
	if strings.TrimSpace(p.DriveID) == "" || strings.TrimSpace(p.PrimaryNode) == "" {
		return fmt.Errorf("replication policy requires drive_id and primary_node: %w", ErrValidation)
	}
	if p.PrimaryEphemeral {
		return fmt.Errorf("ephemeral node %q cannot be primary holder of drive %q: %w", p.PrimaryNode, p.DriveID, ErrValidation)
	}
	if len(p.Targets) == 0 {
		return fmt.Errorf("replication policy for drive %q requires at least one replica target: %w", p.DriveID, ErrValidation)
	}
	permanentTargets := 0
	for _, t := range p.Targets {
		if strings.TrimSpace(t.NodeName) == "" || strings.TrimSpace(t.DestRoot) == "" {
			return fmt.Errorf("replication target requires node_name and dest_root: %w", ErrValidation)
		}
		if t.NodeName == p.PrimaryNode {
			return fmt.Errorf("replication target %q duplicates primary_node: %w", t.NodeName, ErrValidation)
		}
		if t.Ephemeral {
			return fmt.Errorf("ephemeral node %q cannot serve as replicated storage target: %w", t.NodeName, ErrValidation)
		}
		permanentTargets++
	}
	if permanentTargets == 0 {
		return fmt.Errorf("drive %q must have at least one permanent replica target: %w", p.DriveID, ErrValidation)
	}
	return nil
}
