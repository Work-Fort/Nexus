// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"slices"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// UnmarshalJSON decodes a rule and records which hardware limits it sets, so an
// explicit empty value ([], false or 0) differs from an absent one.
func (r *NexusPolicyRule) UnmarshalJSON(b []byte) error {
	type plain NexusPolicyRule
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	var set struct {
		Limits struct {
			Job        *json.RawMessage `json:"job_device_classes"`
			VM         *json.RawMessage `json:"vm_device_classes"`
			Persistent *json.RawMessage `json:"persistent_device_classes"`
			Allow      *json.RawMessage `json:"allow_persistent_hardware"`
			Max        *json.RawMessage `json:"max_persistent_hardware_vms"`
		} `json:"limits"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return err
	}
	p.hardwareFields = nil
	for _, f := range []struct {
		name string
		val  *json.RawMessage
	}{
		{"job_device_classes", set.Limits.Job},
		{"vm_device_classes", set.Limits.VM},
		{"persistent_device_classes", set.Limits.Persistent},
		{"allow_persistent_hardware", set.Limits.Allow},
		{"max_persistent_hardware_vms", set.Limits.Max},
	} {
		if f.val != nil {
			p.hardwareFields = append(p.hardwareFields, f.name)
		}
	}
	*r = NexusPolicyRule(p)
	return nil
}

// restrictsHardware reports whether any of rules sets a hardware limit, which
// opts the whole policy into hardware limits.
func restrictsHardware(rules []NexusPolicyRule) bool {
	return slices.ContainsFunc(rules, func(r NexusPolicyRule) bool { return len(r.hardwareFields) > 0 })
}

// HasHardwareRestrictions reports whether any "nexus" rule sets a hardware limit
// (job_device_classes, vm_device_classes, persistent_device_classes,
// allow_persistent_hardware or max_persistent_hardware_vms). Without one, the
// policy limits no hardware and only the capabilities apply.
func (e *PolicyEngine) HasHardwareRestrictions() bool {
	return e != nil && restrictsHardware(e.nexusRules)
}

// hardwareLimits returns the limits to read rule's hardware grants from. All
// hardware is granted when the policy limits none (restricted is false), and by
// a rule granting "*", policy:admin or policy:delegate that sets no hardware limit itself.
func hardwareLimits(rule NexusPolicyRule, restricted bool) NexusPolicyLimits {
	if !restricted || (len(rule.hardwareFields) == 0 && slices.ContainsFunc(rule.Capabilities, func(c string) bool {
		return c == "*" || c == CapPolicyAdmin || c == CapPolicyDelegate
	})) {
		return domain.OpenLimits()
	}
	return rule.Limits
}
