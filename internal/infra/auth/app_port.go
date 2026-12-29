// SPDX-License-Identifier: Apache-2.0
package auth

import "github.com/Work-Fort/Nexus/internal/domain"

// appPolicy presents a PolicyEngine as the application layer's port.
type appPolicy struct{ *PolicyEngine }

var (
	_ domain.AppPolicy = appPolicy{}
	_ domain.AppPolicy = domain.OpenPolicy{}
)

// AsAppPolicy returns e as a domain.AppPolicy. A nil engine keeps the engine's own
// nil-receiver semantics (no policy in force) and reports Bound() false.
func AsAppPolicy(e *PolicyEngine) domain.AppPolicy {
	return appPolicy{e}
}

// AppPolicyProvider adapts a live engine provider to the application layer's.
func AppPolicyProvider(fn func() *PolicyEngine) func() domain.AppPolicy {
	if fn == nil {
		return nil
	}
	return func() domain.AppPolicy { return AsAppPolicy(fn()) }
}

// EngineOf returns the engine behind p, or nil when no policy is in force.
func EngineOf(p domain.AppPolicy) *PolicyEngine {
	a, _ := p.(appPolicy)
	return a.PolicyEngine
}

func (a appPolicy) Bound() bool { return a.PolicyEngine != nil }

func (a appPolicy) MayActFor(caller Principal, requested string) bool {
	return MayActFor(a.PolicyEngine, caller, requested)
}

func (a appPolicy) DriveAccess(p Principal, caps ...string) domain.DriveAccess {
	return a.PolicyEngine.DriveAccess(p, caps...)
}

func (a appPolicy) DriveSnapshotAdminAccess(p Principal) domain.DriveAccess {
	return a.PolicyEngine.DriveSnapshotAdminAccess(p)
}

func (a appPolicy) HostShareAccess(p Principal) domain.HostShareAccess {
	return a.PolicyEngine.HostShareAccess(p)
}

func (a appPolicy) ImageAccess(p Principal) domain.ImageAccess {
	return a.PolicyEngine.ImageAccess(p)
}

func (a appPolicy) PrivateImageAccess(p Principal) domain.ImageAccess {
	return a.PolicyEngine.PrivateImageAccess(p)
}

func (a appPolicy) HostShareAccessForOwner(owner string) domain.HostShareAccess {
	return a.PolicyEngine.HostShareAccessForOwner(owner)
}

func (a appPolicy) HostShareAccessForOwnerEnforced(owner string) domain.HostShareAccess {
	return a.PolicyEngine.HostShareAccessForOwnerEnforced(owner)
}

func (a appPolicy) VMSecretAccess(p Principal) domain.VMAccess {
	return a.PolicyEngine.VMSecretAccess(p)
}

func (a appPolicy) VMActionAccess(p Principal, caps ...string) domain.VMAccess {
	return a.PolicyEngine.VMActionAccess(p, caps...)
}

func (a appPolicy) VMGrantedAccess(p Principal, caps ...string) domain.VMAccess {
	return a.PolicyEngine.VMGrantedAccess(p, caps...)
}

func (a appPolicy) VMExecAccess(p Principal, ref string) domain.VMAccess {
	return a.PolicyEngine.VMExecAccess(p, ref)
}

func (a appPolicy) VMLaunchAccess(p Principal, ref string) domain.VMAccess {
	return a.PolicyEngine.VMLaunchAccess(p, ref)
}

func (a appPolicy) VMLogAccess(p Principal) domain.VMAccess {
	return a.PolicyEngine.VMLogAccess(p)
}
