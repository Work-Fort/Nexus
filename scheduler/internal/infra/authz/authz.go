// SPDX-License-Identifier: Apache-2.0

// Package authz adapts the authorization policy engine to the scheduler's ports.
package authz

import (
	"errors"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Provider adapts a live policy engine source to domain.CallerPolicy. A nil source stays
// nil; a source that returns a nil engine yields a policy that limits nothing.
func Provider(engine func() *auth.PolicyEngine) func() domain.CallerPolicy {
	if engine == nil {
		return nil
	}
	return func() domain.CallerPolicy { return callerPolicy{engine()} }
}

type callerPolicy struct{ e *auth.PolicyEngine }

func (c callerPolicy) JobAccess(p rootdomain.Principal) domain.JobAccess { return c.e.JobAccess(p) }

func (c callerPolicy) ImageAccess(p rootdomain.Principal) domain.ImageAccess {
	return c.e.ImageAccess(p)
}

func (c callerPolicy) JobDeviceClasses(p rootdomain.Principal) ([]rootdomain.DeviceClass, bool) {
	// open without a policy or when no rule sets a hardware limit
	if !c.e.HasHardwareRestrictions() {
		return nil, false
	}
	// a principal that no rule matches is granted no class
	limits, _ := c.e.EffectiveLimits(p)
	return limits.JobDeviceClasses, true
}

func (c callerPolicy) IsNodeAdmin(p rootdomain.Principal) bool {
	// A nil engine keeps its own nil-receiver semantics (open, except device peers).
	ok, _ := c.e.CheckCapability(p, auth.CapNodeAdmin)
	return ok
}

func (c callerPolicy) GrantsAnyCapability(p rootdomain.Principal, caps ...string) bool {
	return c.e.GrantsAnyCapability(p, caps...)
}

func (c callerPolicy) ReadsAllJobs(p rootdomain.Principal) bool {
	// open without a policy or without nexus rules, closed to device peers
	return c.e.GrantsAnyCapability(p, auth.CapNodeAdmin, auth.CapJobReadAll)
}

func (c callerPolicy) MayActFor(caller rootdomain.Principal, requested string) bool {
	return auth.MayActFor(c.e, caller, requested)
}

// Rules implements domain.PolicyRules.
type Rules struct{}

var (
	_ domain.PolicyRules  = Rules{}
	_ domain.PolicyHolder = (*auth.StorePolicyHolder)(nil)
)

// Validate parses raw and runs its assertion tests.
func (Rules) Validate(raw []byte) (bool, error) {
	engine, err := auth.ParsePolicy(raw)
	if err != nil {
		return false, err
	}
	if err := auth.RunAssertionTests(raw, engine); err != nil {
		return errors.Is(err, auth.ErrAssertionFailed), err
	}
	return false, nil
}

// CheckDelegatedChange is auth.CheckDelegatedPolicyChange.
func (Rules) CheckDelegatedChange(oldRaw, newRaw []byte, bootstrap, caller []string) error {
	return auth.CheckDelegatedPolicyChange(oldRaw, newRaw, bootstrap, caller)
}

// Digest is auth.PolicySHA256.
func (Rules) Digest(raw []byte) string { return auth.PolicySHA256(raw) }

func (c callerPolicy) GrantsExplicit(p rootdomain.Principal, capability string) bool {
	return c.e.GrantsExplicitCapability(p, capability)
}

func (c callerPolicy) ExplicitWithPrefix(p rootdomain.Principal, prefix string) []string {
	return c.e.ExplicitCapabilitiesWithPrefix(p, prefix)
}
