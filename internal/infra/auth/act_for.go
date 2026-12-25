// SPDX-License-Identifier: Apache-2.0

package auth

import "strings"

// CapDeviceUse lets a caller lease other identities' remote devices and name
// another identity as the principal of a request (the lessee of a VM's or
// job's remote device leases). Because it permits acting for other
// identities, only the super-admin tier may grant it.
const CapDeviceUse = "device:use"

// MayActFor reports whether caller may name requested as the principal of a
// request. Naming nobody or itself is always allowed; naming anyone else needs
// device:use or node:admin. pe is the active policy; without one, or without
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
	for _, c := range []string{CapDeviceUse, CapNodeAdmin} {
		if ok, _ := pe.CheckCapability(caller, c); ok {
			return true
		}
	}
	return false
}
