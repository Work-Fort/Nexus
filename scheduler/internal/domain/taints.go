// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"fmt"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// TaintEffect determines how a node taint constrains pod/job scheduling and execution.
type TaintEffect string

const (
	EffectNoSchedule       TaintEffect = "NoSchedule"
	EffectPreferNoSchedule TaintEffect = "PreferNoSchedule"
	EffectNoExecute        TaintEffect = "NoExecute"
)

// Taint marks a node with a scheduling or eviction constraint.
type Taint struct {
	Key    string      `json:"key"`
	Value  string      `json:"value,omitempty"`
	Effect TaintEffect `json:"effect"`
}

// TaintEphemeral automatically repels untolerated jobs from transient/laptop nodes.
var TaintEphemeral = Taint{
	Key:    "ephemeral",
	Value:  "true",
	Effect: EffectNoSchedule,
}

// TaintCloudBroker marks a node with a cloud account (a cloud broker). Unlike other
// taints it is not matched against tolerations: ordinary jobs ignore it, and work that
// needs the host network (host-network jobs, RDMA gang ranks) is never placed on such a
// node, whatever it tolerates, since it could reach the instance metadata service.
var TaintCloudBroker = Taint{
	Key:    rootdomain.NodeTaintCloudBroker,
	Value:  "true",
	Effect: EffectNoSchedule,
}

// WithCloudBrokerTaint returns taints plus TaintCloudBroker when broker is true (once);
// otherwise taints unchanged.
func WithCloudBrokerTaint(taints []Taint, broker bool) []Taint {
	out := append([]Taint(nil), taints...)
	if !broker || HasCloudBrokerTaint(out) {
		return out
	}
	return append(out, TaintCloudBroker)
}

// HasCloudBrokerTaint reports whether taints carry the TaintCloudBroker key.
func HasCloudBrokerTaint(taints []Taint) bool {
	for _, t := range taints {
		if t.Key == TaintCloudBroker.Key {
			return true
		}
	}
	return false
}

// CloudBrokerAdmits reports whether work is admitted on node with respect to
// TaintCloudBroker: host-network work (hostNetwork true: host-network jobs, engines a
// cloud broker refuses, RDMA gang ranks) is refused on a tainted node regardless of
// tolerations; everything else is admitted.
func CloudBrokerAdmits(node NodeScheduleState, hostNetwork bool) (bool, string) {
	if hostNetwork && HasCloudBrokerTaint(node.Taints) {
		return false, "host-network or shared-netns work refused on a cloud broker (" + TaintCloudBroker.Key + ")"
	}
	return true, ""
}

// TaintNoLocalWorkloads marks a node that runs no local workloads (scheduler.local_workloads:
// false, a broker-only node). Like TaintCloudBroker it is not matched against tolerations:
// no local work is ever placed on such a node, whatever it tolerates; only cloud work
// (cloud:<pool> steps, brokered from the node) is admitted.
var TaintNoLocalWorkloads = Taint{
	Key:    rootdomain.NodeTaintNoLocalWorkloads,
	Value:  "true",
	Effect: EffectNoSchedule,
}

// WithNoLocalWorkloadsTaint returns taints plus TaintNoLocalWorkloads when on is true
// (once); otherwise taints unchanged.
func WithNoLocalWorkloadsTaint(taints []Taint, on bool) []Taint {
	out := append([]Taint(nil), taints...)
	if !on || HasNoLocalWorkloadsTaint(out) {
		return out
	}
	return append(out, TaintNoLocalWorkloads)
}

// HasNoLocalWorkloadsTaint reports whether taints carry the TaintNoLocalWorkloads key.
func HasNoLocalWorkloadsTaint(taints []Taint) bool {
	for _, t := range taints {
		if t.Key == TaintNoLocalWorkloads.Key {
			return true
		}
	}
	return false
}

// LocalWorkloadsAdmits reports whether work is admitted on node with respect to
// TaintNoLocalWorkloads: local work (cloud false) is refused on a tainted node
// regardless of tolerations; cloud work is admitted.
func LocalWorkloadsAdmits(node NodeScheduleState, cloud bool) (bool, string) {
	if !cloud && HasNoLocalWorkloadsTaint(node.Taints) {
		return false, "local work refused on a node without local workloads (" + TaintNoLocalWorkloads.Key + ")"
	}
	return true, ""
}

// TolerationOperator specifies how a Toleration matches a Taint.
type TolerationOperator string

const (
	TolerationEqual  TolerationOperator = "Equal"
	TolerationExists TolerationOperator = "Exists"
)

// Toleration allows a job to schedule onto or remain running on a tainted node.
type Toleration struct {
	Key      string             `json:"key"`
	Operator TolerationOperator `json:"operator,omitempty"`
	Value    string             `json:"value,omitempty"`
	Effect   TaintEffect        `json:"effect,omitempty"`
}

// Matches reports whether t tolerates target taint.
func (t Toleration) Matches(target Taint) bool {
	if t.Effect != "" && t.Effect != target.Effect {
		return false
	}
	op := t.Operator
	if op == "" {
		if t.Value == "" {
			op = TolerationExists
		} else {
			op = TolerationEqual
		}
	}
	if op == TolerationExists && t.Key == "" {
		return true
	}
	if t.Key != target.Key {
		return false
	}
	if op == TolerationExists {
		return true
	}
	return t.Value == target.Value
}

// ParseToleration parses `key`, `key=val`, `key:Effect`, or `key=val:Effect`.
func ParseToleration(raw string) (Toleration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Toleration{}, fmt.Errorf("empty toleration: %w", rootdomain.ErrValidation)
	}
	var effect TaintEffect
	if mainPart, effPart, hasEffect := strings.Cut(s, ":"); hasEffect {
		eff := TaintEffect(strings.TrimSpace(effPart))
		switch eff {
		case EffectNoSchedule, EffectPreferNoSchedule, EffectNoExecute:
			effect = eff
		default:
			return Toleration{}, fmt.Errorf("unsupported taint effect %q: %w", effPart, rootdomain.ErrValidation)
		}
		s = strings.TrimSpace(mainPart)
	}
	if k, v, hasEq := strings.Cut(s, "="); hasEq {
		k = strings.TrimSpace(k)
		if k == "" {
			return Toleration{}, fmt.Errorf("toleration key required in %q: %w", raw, rootdomain.ErrValidation)
		}
		return Toleration{
			Key:      k,
			Operator: TolerationEqual,
			Value:    strings.TrimSpace(v),
			Effect:   effect,
		}, nil
	}
	if s == "*" {
		return Toleration{Key: "", Operator: TolerationExists, Effect: effect}, nil
	}
	return Toleration{
		Key:      s,
		Operator: TolerationExists,
		Effect:   effect,
	}, nil
}

// NodeScheduleState captures cluster scheduling flags and taints for one node.
type NodeScheduleState struct {
	Name      string  `json:"name"`
	Cordoned  bool    `json:"cordoned,omitempty"`
	Draining  bool    `json:"draining,omitempty"`
	Ephemeral bool    `json:"ephemeral,omitempty"`
	Taints    []Taint `json:"taints,omitempty"`
}

// NodeRoleCapabilities returns whether a node may participate in Raft voting, leadership,
// floating VIP ownership, or acting as sole holder of cluster state. Ephemeral nodes are
// strictly disallowed from all four.
func NodeRoleCapabilities(n NodeScheduleState) (canVote, canLead, canHoldVIP, canHoldSoleState bool) {
	if n.Ephemeral {
		return false, false, false, false
	}
	return true, true, true, true
}

// EffectiveTaints returns n.Taints plus TaintEphemeral when n.Ephemeral is true.
func EffectiveTaints(n NodeScheduleState) []Taint {
	out := append([]Taint(nil), n.Taints...)
	if !n.Ephemeral {
		return out
	}
	for _, t := range out {
		if t.Key == TaintEphemeral.Key && t.Effect == TaintEphemeral.Effect {
			return out
		}
	}
	return append(out, TaintEphemeral)
}

func toleratedByAny(t Taint, tols []Toleration) bool {
	for _, tol := range tols {
		if tol.Matches(t) {
			return true
		}
	}
	return false
}

// EvaluateTaints checks cordon/drain state and taints against job tolerations.
func EvaluateTaints(node NodeScheduleState, tolerations []Toleration) (admitted bool, penalty int, evict bool, reason string) {
	admitted = true
	var reasons []string

	if node.Cordoned {
		admitted = false
		reasons = append(reasons, "node cordoned")
	}
	if node.Draining {
		admitted = false
		reasons = append(reasons, "node draining")
	}

	for _, taint := range EffectiveTaints(node) {
		// TaintCloudBroker only repels host-network work (CloudBrokerAdmits).
		// TaintNoLocalWorkloads repels all local work (LocalWorkloadsAdmits).
		if taint.Key == TaintCloudBroker.Key || taint.Key == TaintNoLocalWorkloads.Key {
			continue
		}
		if toleratedByAny(taint, tolerations) {
			continue
		}
		switch taint.Effect {
		case EffectNoExecute:
			admitted = false
			evict = true
			reasons = append(reasons, fmt.Sprintf("untolerated %s (%s)", taint.Key, taint.Effect))
		case EffectNoSchedule:
			admitted = false
			reasons = append(reasons, fmt.Sprintf("untolerated %s (%s)", taint.Key, taint.Effect))
		case EffectPreferNoSchedule:
			penalty += 10
		}
	}
	return admitted, penalty, evict, strings.Join(reasons, "; ")
}

// DrainCandidate represents an active job on a node undergoing cordon/drain or disconnect prep.
type DrainCandidate struct {
	JobID       string       `json:"job_id"`
	Preemptible bool         `json:"preemptible,omitempty"`
	Tolerations []Toleration `json:"tolerations,omitempty"`
}

// PlanNodeDrain partitions active jobs into those evicted/requeued immediately (preemptible or
// failing untolerated NoExecute taints) and ordinary jobs allowed to finish gracefully.
func PlanNodeDrain(node NodeScheduleState, running []DrainCandidate) (evictImmediate []string, waitGraceful []string) {
	for _, job := range running {
		_, _, evict, _ := EvaluateTaints(node, job.Tolerations)
		if job.Preemptible || evict {
			evictImmediate = append(evictImmediate, job.JobID)
			continue
		}
		waitGraceful = append(waitGraceful, job.JobID)
	}
	return evictImmediate, waitGraceful
}

// parseTolerations parses a JSON array of toleration strings (`key[=val][:Effect]`) or
// Toleration objects for jobs and placed requests.
func parseTolerations(raw json.RawMessage, prefix string) ([]Toleration, []string) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, []string{prefix + "tolerations: an array of toleration strings or objects"}
	}
	var out []Toleration
	var errs []string
	for i, item := range items {
		var str string
		if json.Unmarshal(item, &str) == nil {
			tol, err := ParseToleration(str)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%stolerations[%d]: %v", prefix, i, err))
				continue
			}
			out = append(out, tol)
			continue
		}
		var tol Toleration
		if err := json.Unmarshal(item, &tol); err != nil {
			errs = append(errs, fmt.Sprintf("%stolerations[%d]: invalid toleration", prefix, i))
			continue
		}
		if tol.Effect != "" && tol.Effect != EffectNoSchedule && tol.Effect != EffectPreferNoSchedule && tol.Effect != EffectNoExecute {
			errs = append(errs, fmt.Sprintf("%stolerations[%d]: unsupported effect %q", prefix, i, tol.Effect))
			continue
		}
		if tol.Operator != "" && tol.Operator != TolerationEqual && tol.Operator != TolerationExists {
			errs = append(errs, fmt.Sprintf("%stolerations[%d]: unsupported operator %q", prefix, i, tol.Operator))
			continue
		}
		out = append(out, tol)
	}
	return out, errs
}
