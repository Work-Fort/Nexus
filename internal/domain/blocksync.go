// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"strings"
)

// SyncBlockNode describes one permanent node backing a synchronous block replication resource.
type SyncBlockNode struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Port      int    `json:"port,omitempty"`
	Device    string `json:"device"`
	Disk      string `json:"disk"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
}

// SyncBlockResource describes an optional zero-RPO synchronous replicated block device
// (for example, DRBD protocol C) restricted strictly to permanent cluster nodes.
type SyncBlockResource struct {
	Name        string          `json:"name"`
	Protocol    string          `json:"protocol,omitempty"` // A, B, or C (default C)
	PrimaryNode string          `json:"primary_node"`
	Nodes       []SyncBlockNode `json:"nodes"`
	AutoPromote bool            `json:"auto_promote,omitempty"`
}

// SyncBlockStatus reports observed synchronous block resource state on the local node.
type SyncBlockStatus struct {
	Resource   string            `json:"resource"`
	Role       string            `json:"role"`
	DiskState  string            `json:"disk_state"`
	PeerStates map[string]string `json:"peer_states,omitempty"`
	InSync     bool              `json:"in_sync"`
}

// SyncBlockBackend abstracts optional strict-sync block replication without linking GPL code.
type SyncBlockBackend interface {
	EnsureResource(ctx context.Context, res SyncBlockResource) error
	PromotePrimary(ctx context.Context, name string) error
	DemoteSecondary(ctx context.Context, name string) error
	Disconnect(ctx context.Context, name string) error
	Status(ctx context.Context, name string) (SyncBlockStatus, error)
}

// Validate enforces strict durability rules: at least two permanent nodes, valid protocol,
// and no ephemeral primary or replica members.
func (r SyncBlockResource) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("sync block resource name is required: %w", ErrValidation)
	}
	if strings.TrimSpace(r.PrimaryNode) == "" {
		return fmt.Errorf("sync block resource %q primary_node is required: %w", r.Name, ErrValidation)
	}
	proto := strings.ToUpper(strings.TrimSpace(r.Protocol))
	if proto == "" {
		proto = "C"
	}
	switch proto {
	case "A", "B", "C":
	default:
		return fmt.Errorf("sync block resource %q invalid protocol %q (want A, B, or C): %w", r.Name, r.Protocol, ErrValidation)
	}
	if len(r.Nodes) < 2 {
		return fmt.Errorf("sync block resource %q requires at least 2 permanent nodes: %w", r.Name, ErrValidation)
	}

	seen := make(map[string]struct{}, len(r.Nodes))
	foundPrimary := false
	for _, n := range r.Nodes {
		if strings.TrimSpace(n.Name) == "" {
			return fmt.Errorf("sync block resource %q node name is required: %w", r.Name, ErrValidation)
		}
		if n.Ephemeral {
			return fmt.Errorf("ephemeral node %q cannot participate in strict-sync block replication %q: %w", n.Name, r.Name, ErrValidation)
		}
		if _, dup := seen[n.Name]; dup {
			return fmt.Errorf("sync block resource %q duplicate node %q: %w", r.Name, n.Name, ErrValidation)
		}
		seen[n.Name] = struct{}{}
		if strings.TrimSpace(n.Address) == "" || strings.TrimSpace(n.Device) == "" || strings.TrimSpace(n.Disk) == "" {
			return fmt.Errorf("sync block node %q requires address, device, and disk: %w", n.Name, ErrValidation)
		}
		if n.Port < 0 || n.Port > 65535 {
			return fmt.Errorf("sync block node %q port %d out of range: %w", n.Name, n.Port, ErrValidation)
		}
		if n.Name == r.PrimaryNode {
			foundPrimary = true
		}
	}
	if !foundPrimary {
		return fmt.Errorf("sync block resource %q primary_node %q not in nodes: %w", r.Name, r.PrimaryNode, ErrValidation)
	}
	return nil
}
