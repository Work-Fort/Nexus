// SPDX-License-Identifier: Apache-2.0

package auth

import "strings"

// CapDeviceUse lets a caller lease other identities' remote devices for
// itself. It does not, on its own, let the caller name another identity as
// the principal of a request: that needs CapDeviceDelegate. Only the
// super-admin tier may grant it.
const CapDeviceUse = "device:use"

// CapDeviceDelegate lets a caller name another identity as the principal of a
// request (the lessee of a VM's or job's remote device leases), so the
// caller acts for that identity. Personal device:use rights never imply it.
// Only the super-admin tier may grant it.
const CapDeviceDelegate = "device:delegate"

// MayActFor reports whether caller may name requested as the principal of a
// request. Naming nobody or itself is always allowed; naming anyone else needs
// device:delegate or node:admin (device:use alone is not enough). pe is the active policy; without one, or without
// nexus rules, nothing limits the caller (as for the other capability checks
// made in handlers).
func MayActFor(pe *PolicyEngine, caller Principal, requested string) bool {
	requested = strings.TrimSpace(requested)
	if requested == "" || requested == strings.TrimSpace(caller.Subject) {
		return true
	}
	if !pe.HasNexusRules() {
		return true
	}
	for _, c := range []string{CapDeviceDelegate, CapNodeAdmin} {
		if ok, _ := pe.CheckCapability(caller, c); ok {
			return true
		}
	}
	return false
}
