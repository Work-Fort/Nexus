// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// EvictionTaint mirrors Kubernetes/scheduler taint semantics for VM/container eviction.
type EvictionTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"` // NoSchedule, PreferNoSchedule, NoExecute
}

// EvictionToleration allows a container/VM to remain on or migrate onto a tainted peer.
type EvictionToleration struct {
	Key      string `json:"key"`
	Operator string `json:"operator,omitempty"` // Equal, Exists
	Value    string `json:"value,omitempty"`
	Effect   string `json:"effect,omitempty"`
}

// EvictionPeer describes a candidate target node for migrated workloads.
type EvictionPeer struct {
	Name      string          `json:"name"`
	Ephemeral bool            `json:"ephemeral,omitempty"`
	Cordoned  bool            `json:"cordoned,omitempty"`
	Draining  bool            `json:"draining,omitempty"`
	Taints    []EvictionTaint `json:"taints,omitempty"`
}

// EvictionRequest instructs a node's WorkloadEvictor to shunt running workloads elsewhere.
type EvictionRequest struct {
	Reason          string          `json:"reason,omitempty"`
	SourceNode      string          `json:"source_node,omitempty"`
	PreferredTarget string          `json:"preferred_target,omitempty"`
	PreferPermanent bool            `json:"prefer_permanent,omitempty"`
	SourceTaints    []EvictionTaint `json:"source_taints,omitempty"`
	Candidates      []EvictionPeer  `json:"candidates,omitempty"`
}

// MigratedWorkload summarizes the outcome of evicting or migrating one container/VM.
type MigratedWorkload struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	FromNode   string `json:"from_node,omitempty"`
	ToNode     string `json:"to_node,omitempty"`
	WasRunning bool   `json:"was_running,omitempty"`
	NewID      string `json:"new_id,omitempty"`
	Error      string `json:"error,omitempty"`
	// CleanupError is set when the VM moved but removing the source's copy
	// (the VM or its drives) failed.
	CleanupError string `json:"cleanup_error,omitempty"`
}

// WorkloadEvictor migrates local running containers/VMs onto eligible peer nodes.
type WorkloadEvictor interface {
	EvictWorkloads(ctx context.Context, req EvictionRequest) ([]MigratedWorkload, error)
}

// Matches reports whether t tolerates target.
func (t EvictionToleration) Matches(target EvictionTaint) bool {
	if t.Effect != "" && t.Effect != target.Effect {
		return false
	}
	op := t.Operator
	if op == "" {
		if t.Value == "" {
			op = "Exists"
		} else {
			op = "Equal"
		}
	}
	if op == "Exists" && t.Key == "" {
		return true
	}
	if t.Key != target.Key {
		return false
	}
	if op == "Exists" {
		return true
	}
	return t.Value == target.Value
}

// VMIsPinned reports whether tags explicitly protect the VM from automatic eviction.
func VMIsPinned(tags []string) bool {
	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "pinned" || tag == "evict-never" || tag == "evict=never" {
			return true
		}
	}
	return false
}

// VMIsEvictable reports whether tags mark the VM as overflow/evictable (able to spill onto
// an ephemeral workstation node when permanent inference nodes need room).
func VMIsEvictable(tags []string) bool {
	if VMIsPinned(tags) {
		return false
	}
	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "evictable" || tag == "overflow" {
			return true
		}
	}
	return false
}

// ParseVMTolerations extracts taint tolerations from VM tags:
//   - "tolerate-<key>" (valid lowercase VM tag syntax; "tolerate-any" matches any taint)
//   - "tolerate:<key>[=<val>][:<Effect>]" (full taint expression syntax)
//
// VMs tagged "evictable" or "overflow" automatically tolerate ephemeral=true:NoSchedule so they
// can overflow to a docked transient node.
func ParseVMTolerations(tags []string) []EvictionToleration {
	var out []EvictionToleration
	for _, raw := range tags {
		trimmed := strings.TrimSpace(raw)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "tolerate-") {
			key := strings.TrimSpace(lower[len("tolerate-"):])
			switch key {
			case "":
			case "any":
				out = append(out, EvictionToleration{Key: "", Operator: "Exists"})
			default:
				out = append(out, EvictionToleration{Key: key, Operator: "Exists"})
			}
			continue
		}
		if !strings.HasPrefix(lower, "tolerate:") {
			continue
		}
		expr := strings.TrimSpace(trimmed[len("tolerate:"):])
		if expr == "" {
			continue
		}
		var effect string
		if mainPart, effPart, hasEffect := strings.Cut(expr, ":"); hasEffect {
			eff := strings.TrimSpace(effPart)
			switch eff {
			case "NoSchedule", "PreferNoSchedule", "NoExecute":
				effect = eff
			default:
				continue
			}
			expr = strings.TrimSpace(mainPart)
		}
		if k, v, hasEq := strings.Cut(expr, "="); hasEq {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			out = append(out, EvictionToleration{
				Key:      k,
				Operator: "Equal",
				Value:    strings.TrimSpace(v),
				Effect:   effect,
			})
			continue
		}
		if expr == "*" {
			out = append(out, EvictionToleration{Key: "", Operator: "Exists", Effect: effect})
			continue
		}
		out = append(out, EvictionToleration{Key: expr, Operator: "Exists", Effect: effect})
	}
	if VMIsEvictable(tags) {
		out = append(out, EvictionToleration{
			Key:      "ephemeral",
			Operator: "Equal",
			Value:    "true",
			Effect:   "NoSchedule",
		})
	}
	return out
}

func evictTolerated(t EvictionTaint, tols []EvictionToleration) bool {
	for _, tol := range tols {
		if tol.Matches(t) {
			return true
		}
	}
	return false
}

// PeerAdmitsVM evaluates whether a VM with tags may migrate onto peer, returning admission
// and cumulative PreferNoSchedule penalty.
func PeerAdmitsVM(peer EvictionPeer, tags []string) (admitted bool, penalty int) {
	if peer.Cordoned || peer.Draining {
		return false, 0
	}
	taints := append([]EvictionTaint(nil), peer.Taints...)
	if peer.Ephemeral {
		hasEphem := false
		for _, t := range taints {
			if t.Key == "ephemeral" && t.Effect == "NoSchedule" {
				hasEphem = true
				break
			}
		}
		if !hasEphem {
			taints = append(taints, EvictionTaint{Key: "ephemeral", Value: "true", Effect: "NoSchedule"})
		}
	}

	tols := ParseVMTolerations(tags)
	for _, taint := range taints {
		if evictTolerated(taint, tols) {
			continue
		}
		switch taint.Effect {
		case "NoExecute", "NoSchedule":
			return false, 0
		case "PreferNoSchedule":
			penalty += 10
		}
	}
	return true, penalty
}

// ShouldEvictForTaints reports whether a running VM with tags should be evicted from a node
// given sourceTaints. Pinned VMs are never automatically evicted; empty sourceTaints means
// an explicit drain/evacuation targeting all non-pinned VMs.
func ShouldEvictForTaints(sourceTaints []EvictionTaint, tags []string) bool {
	if VMIsPinned(tags) {
		return false
	}
	if len(sourceTaints) == 0 {
		return true
	}
	tols := ParseVMTolerations(tags)
	for _, taint := range sourceTaints {
		if taint.Effect != "NoExecute" {
			continue
		}
		if !evictTolerated(taint, tols) {
			return true
		}
	}
	return false
}

// ErrNodeUnschedulable means this node refuses new VMs right now: it is
// cordoned or draining, or carries a NoSchedule/NoExecute taint the VM does
// not tolerate. Another node, or a later retry, may admit the VM.
var ErrNodeUnschedulable = errors.New("node unschedulable")

// System taint keys the scheduler sets on a node. They mirror the scheduler's
// TaintNoLocalWorkloads and TaintCloudBroker and are never matched against
// VM tolerations.
const (
	// NodeTaintNoLocalWorkloads marks a node that runs no local workloads.
	NodeTaintNoLocalWorkloads = "no-local-workloads"
	// NodeTaintCloudBroker marks a node holding a cloud account; it only
	// repels host-network work, never an ordinary VM.
	NodeTaintCloudBroker = "cloud-broker"
)

// CheckNodeNotCordoned returns an ErrNodeUnschedulable when node is
// cordoned or draining. Unlike CheckNodeAdmitsVM it ignores taints.
func CheckNodeNotCordoned(node EvictionPeer) error {
	name := node.Name
	if name == "" {
		name = "this node"
	} else {
		name = "node " + name
	}
	if node.Cordoned {
		return fmt.Errorf("%s is cordoned: %w", name, ErrNodeUnschedulable)
	}
	if node.Draining {
		return fmt.Errorf("%s is draining: %w", name, ErrNodeUnschedulable)
	}
	return nil
}

// CheckNodeAdmitsVM reports whether a VM with tags may be created or started
// on the node described by node. It applies the same rules as PeerAdmitsVM
// (an ephemeral node carries an implicit ephemeral=true:NoSchedule taint) and
// returns an ErrNodeUnschedulable naming the reason when it may not:
// cordoned, draining, the no-local-workloads system taint (refused whatever
// the VM tolerates), or the first untolerated NoSchedule/NoExecute taint. The
// cloud-broker system taint is ignored.
// PreferNoSchedule is a soft preference and never refuses.
func CheckNodeAdmitsVM(node EvictionPeer, tags []string) error {
	if err := CheckNodeNotCordoned(node); err != nil {
		return err
	}
	name := node.Name
	if name == "" {
		name = "this node"
	} else {
		name = "node " + name
	}
	taints := node.Taints
	if node.Ephemeral {
		taints = append(append([]EvictionTaint(nil), taints...),
			EvictionTaint{Key: "ephemeral", Value: "true", Effect: "NoSchedule"})
	}
	// System taints are not matched against tolerations (as in the
	// scheduler's EvaluateTaints): no-local-workloads refuses every local VM,
	// whatever it tolerates, and cloud-broker never blocks an ordinary VM.
	for _, t := range taints {
		if t.Key == NodeTaintNoLocalWorkloads {
			return fmt.Errorf("%s runs no local workloads (%s): %w", name, t.String(), ErrNodeUnschedulable)
		}
	}
	tols := ParseVMTolerations(tags)
	for _, t := range taints {
		if t.Effect != "NoSchedule" && t.Effect != "NoExecute" {
			continue
		}
		if t.Key == NodeTaintCloudBroker {
			continue
		}
		if evictTolerated(t, tols) {
			continue
		}
		return fmt.Errorf("%s has taint %s that the vm does not tolerate (tag it tolerate-%s or tolerate:%s): %w",
			name, t.String(), t.Key, t.String(), ErrNodeUnschedulable)
	}
	return nil
}

// String formats t as key[=value]:Effect.
func (t EvictionTaint) String() string {
	if t.Value == "" {
		return t.Key + ":" + t.Effect
	}
	return t.Key + "=" + t.Value + ":" + t.Effect
}
