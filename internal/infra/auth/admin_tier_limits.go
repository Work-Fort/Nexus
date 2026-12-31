// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"fmt"
	"sort"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// checkLimitsWiden refuses a delegated change that widens the limits an existing principal
// already had. For every identity or group named anywhere in either document, the limits
// merged over every rule that applies to it (directly, through the groups that contain it,
// transitively, or by "*"), merged exactly as the policy engine does, may not grow when it
// is matched both before and after the change. A principal no rule applied to before
// (onboarding) may get any limits except allow_root, which checkAllowRoot guards.
func checkLimitsWiden(oldDoc, newDoc PolicyDocument) error {
	names := map[string]bool{}
	for _, doc := range []PolicyDocument{oldDoc, newDoc} {
		for g, members := range doc.Groups {
			addNames(names, g)
			addNames(names, members...)
		}
		for _, r := range doc.Nexus {
			addNames(names, r.Principals...)
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		before, ok := effectiveLimits(oldDoc, n)
		if !ok {
			continue
		}
		after, ok := effectiveLimits(newDoc, n)
		if !ok {
			continue
		}
		if field := widenedLimit(before, after); field != "" {
			return fmt.Errorf("widening limits.%s for %q: %w", field, n, ErrDelegatedPolicyChange)
		}
	}
	return nil
}

// effectiveLimits merges the limits of every rule in doc that applies to name, directly,
// through the groups that contain it (transitively) or by "*".
func effectiveLimits(doc PolicyDocument, name string) (NexusPolicyLimits, bool) {
	in := groupsContaining(map[string]bool{name: true}, doc)
	return mergeMatchingLimits(doc.Nexus, func(r NexusPolicyRule) bool { return appliesTo(r, in) })
}

// widenedLimit names the first limit that grows from before to after, or "".
func widenedLimit(before, after NexusPolicyLimits) string {
	// caps where 0 means unlimited
	grew := func(b, a int) bool { return b > 0 && (a == 0 || a > b) }
	type capField struct {
		name string
		b, a int
	}
	ints := []capField{
		{"max_vms", before.MaxVMs, after.MaxVMs},
		{"max_cores", before.MaxCores, after.MaxCores},
		{"max_memory_gib", before.MaxMemoryGiB, after.MaxMemoryGiB},
		{"max_storage_gib", before.MaxStorageGiB, after.MaxStorageGiB},
		{"max_idle_minutes", before.MaxIdleMinutes, after.MaxIdleMinutes},
		{"max_duration_minutes", before.MaxDurationMinutes, after.MaxDurationMinutes},
	}
	// The persistent sub-ceilings only mean something while do-not-reap is allowed; a first
	// allow_do_not_reap is caught below.
	if before.AllowDoNotReap && after.AllowDoNotReap {
		ints = append(ints,
			capField{"max_persistent_vms", before.MaxPersistentVMs, after.MaxPersistentVMs},
			capField{"max_persistent_cores", before.MaxPersistentCores, after.MaxPersistentCores},
			capField{"max_persistent_memory_gib", before.MaxPersistentMemoryGiB, after.MaxPersistentMemoryGiB},
		)
	}
	for _, f := range ints {
		if grew(f.b, f.a) {
			return f.name
		}
	}
	// stopped_ttl_sec: 0 is the daemon default, not unlimited, and rules merge by the largest
	// value, so only a larger value widens.
	if after.StoppedTTLSec > before.StoppedTTLSec {
		return "stopped_ttl_sec"
	}
	if domain.MissingDeviceClass(before.JobDeviceClasses, after.JobDeviceClasses) != "" {
		return "job_device_classes"
	}
	if domain.MissingDeviceClass(before.VMDeviceClasses, after.VMDeviceClasses) != "" {
		return "vm_device_classes"
	}
	if before.AllowPersistentHardware && after.AllowPersistentHardware {
		if domain.MissingDeviceClass(before.PersistentDeviceClasses, after.PersistentDeviceClasses) != "" {
			return "persistent_device_classes"
		}
		if grew(before.MaxPersistentHardwareVMs, after.MaxPersistentHardwareVMs) {
			return "max_persistent_hardware_vms"
		}
	}
	switch {
	case !before.AllowPersistentHardware && after.AllowPersistentHardware:
		return "allow_persistent_hardware"
	case !before.AllowDoNotReap && after.AllowDoNotReap:
		return "allow_do_not_reap"
	case !before.AllowRoot && after.AllowRoot:
		return "allow_root"
	}
	return ""
}

// ProtectedCapabilities returns the capabilities, besides "*" and policy:admin, that only the
// super-admin tier may grant or widen.
func ProtectedCapabilities() []string {
	return append([]string(nil), protectedCapabilities...)
}

// KnownCapabilities returns every capability name the policy engine checks, sorted, with
// "*" first.
func KnownCapabilities() []string {
	set := map[string]bool{CapPolicyAdmin: true, CapPolicyDelegate: true}
	for _, c := range protectedCapabilities {
		set[c] = true
	}
	for _, c := range []string{"build:submit", "drive:create", "vm:read", "vm:metrics", CapVMPreview, capVMLaunch, capVMExec, "vm:delete", CapVMLogs} {
		set[c] = true
	}
	out := make([]string, 0, len(set)+1)
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return append([]string{"*"}, out...)
}

// IsProtectedCapability reports whether c is "*", policy:admin or a protected capability.
func IsProtectedCapability(c string) bool {
	if c == "*" || c == CapPolicyAdmin {
		return true
	}
	for _, p := range protectedCapabilities {
		if p == c {
			return true
		}
	}
	return false
}
