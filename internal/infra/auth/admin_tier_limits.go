// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"fmt"
	"sort"
)

// checkLimitsWiden refuses a delegated change that widens the limits an existing principal
// already had: for every principal named by a rule in both documents, the limits merged over
// the rules naming it directly (0 = unlimited wins, else the largest value; boolean gates are
// OR'd) may not grow. A principal no rule named before (onboarding) may get any limits except
// allow_root, which checkAllowRoot guards.
func checkLimitsWiden(oldDoc, newDoc PolicyDocument) error {
	oldL, newL := limitsByPrincipal(oldDoc), limitsByPrincipal(newDoc)
	names := make([]string, 0, len(newL))
	for n := range newL {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		before, ok := oldL[n]
		if !ok {
			continue
		}
		if field := widenedLimit(before, newL[n]); field != "" {
			return fmt.Errorf("widening limits.%s for %q: %w", field, n, ErrDelegatedPolicyChange)
		}
	}
	return nil
}

func limitsByPrincipal(doc PolicyDocument) map[string]NexusPolicyLimits {
	out := map[string]NexusPolicyLimits{}
	for _, r := range doc.Nexus {
		for _, p := range r.Principals {
			n := normIdentity(p)
			if n == "" {
				continue
			}
			if cur, ok := out[n]; ok {
				out[n] = mergeLimits(cur, r.Limits)
			} else {
				out[n] = r.Limits
			}
		}
	}
	return out
}

// mergeLimitValue merges two caps where 0 means unlimited.
func mergeLimitValue(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

func mergeLimits(a, b NexusPolicyLimits) NexusPolicyLimits {
	a.MaxVMs = mergeLimitValue(a.MaxVMs, b.MaxVMs)
	a.MaxCores = mergeLimitValue(a.MaxCores, b.MaxCores)
	a.MaxMemoryGiB = mergeLimitValue(a.MaxMemoryGiB, b.MaxMemoryGiB)
	a.MaxStorageGiB = mergeLimitValue(a.MaxStorageGiB, b.MaxStorageGiB)
	a.MaxIdleMinutes = mergeLimitValue(a.MaxIdleMinutes, b.MaxIdleMinutes)
	a.MaxDurationMinutes = mergeLimitValue(a.MaxDurationMinutes, b.MaxDurationMinutes)
	a.StoppedTTLSec = mergeLimitValue(a.StoppedTTLSec, b.StoppedTTLSec)
	a.MaxPersistentVMs = mergeLimitValue(a.MaxPersistentVMs, b.MaxPersistentVMs)
	a.MaxPersistentCores = mergeLimitValue(a.MaxPersistentCores, b.MaxPersistentCores)
	a.MaxPersistentMemoryGiB = mergeLimitValue(a.MaxPersistentMemoryGiB, b.MaxPersistentMemoryGiB)
	a.GPU = a.GPU || b.GPU
	a.AllowDoNotReap = a.AllowDoNotReap || b.AllowDoNotReap
	a.AllowRoot = a.AllowRoot || b.AllowRoot
	return a
}

// widenedLimit names the first limit that grows from before to after, or "".
func widenedLimit(before, after NexusPolicyLimits) string {
	grew := func(b, a int) bool { return b > 0 && (a == 0 || a > b) }
	ints := []struct {
		name string
		b, a int
	}{
		{"max_vms", before.MaxVMs, after.MaxVMs},
		{"max_cores", before.MaxCores, after.MaxCores},
		{"max_memory_gib", before.MaxMemoryGiB, after.MaxMemoryGiB},
		{"max_storage_gib", before.MaxStorageGiB, after.MaxStorageGiB},
		{"max_idle_minutes", before.MaxIdleMinutes, after.MaxIdleMinutes},
		{"max_duration_minutes", before.MaxDurationMinutes, after.MaxDurationMinutes},
		{"stopped_ttl_sec", before.StoppedTTLSec, after.StoppedTTLSec},
		{"max_persistent_vms", before.MaxPersistentVMs, after.MaxPersistentVMs},
		{"max_persistent_cores", before.MaxPersistentCores, after.MaxPersistentCores},
		{"max_persistent_memory_gib", before.MaxPersistentMemoryGiB, after.MaxPersistentMemoryGiB},
	}
	for _, f := range ints {
		if grew(f.b, f.a) {
			return f.name
		}
	}
	switch {
	case !before.GPU && after.GPU:
		return "gpu"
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
	for _, c := range []string{"build:submit", "drive:create", "vm:read", "vm:metrics", capVMLaunch, capVMExec, "vm:delete", CapVMLogs} {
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
