// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Admin capabilities.
const (
	// CapPolicyAdmin marks a protected super-admin: may change any part of the policy.
	CapPolicyAdmin = "policy:admin"
	// CapPolicyDelegate marks a delegated operations admin: may onboard and manage agents (API
	// keys, ordinary policy rules) but never touch the super-admin tier.
	CapPolicyDelegate = "policy:delegate"
	// CapKeyAdmin marks a delegated operations admin that manages API keys.
	CapKeyAdmin = "key:admin"
	// CapAdminKeys is the legacy alias of CapKeyAdmin.
	CapAdminKeys = "admin:keys"
)

// AdminTier is the administrative tier of a caller.
type AdminTier = domain.AdminTier

// The administrative tiers (see domain.AdminTier).
const (
	TierNone      = domain.TierNone
	TierDelegated = domain.TierDelegated
	TierSuper     = domain.TierSuper
)

// ParseAdminTier is the inverse of String (unknown names are TierNone).
func ParseAdminTier(s string) AdminTier {
	switch strings.TrimSpace(s) {
	case "super":
		return TierSuper
	case "delegated":
		return TierDelegated
	default:
		return TierNone
	}
}

// AdminAuthority decides administrative tiers from the live policy and the configured bootstrap
// admins (protected super-admins named in daemon configuration, which no policy can lock out).
type AdminAuthority struct {
	Policy          func() *PolicyEngine
	BootstrapAdmins []string
}

func (a *AdminAuthority) engine() *PolicyEngine {
	if a == nil || a.Policy == nil {
		return nil
	}
	return a.Policy()
}

// IsBootstrapAdmin reports whether p matches a configured bootstrap admin by subject, email or
// one of its own (token) groups. Policy groups never make a bootstrap admin.
func IsBootstrapAdmin(bootstrap []string, p Principal) bool {
	if len(bootstrap) == 0 || p.AuthMethod == AuthMethodDevicePeer {
		return false
	}
	ids := map[string]bool{}
	for _, s := range []string{p.Identity(), p.Email} {
		if s = strings.TrimSpace(s); s != "" {
			ids[s] = true
		}
	}
	// The bare subject: agents by name, and an OIDC person only for a
	// provider-assigned subject (deprecated form).
	if !p.IsOIDC() || p.LegacyBareSubject() {
		if s := strings.TrimSpace(p.Subject); s != "" {
			ids[s] = true
		}
	}
	for _, g := range p.Groups {
		g = normIdentity(g)
		if g != "" && !(p.IsOIDC() && reservedTokenGroup(g)) {
			ids["group:"+g] = true
		}
	}
	for _, b := range bootstrap {
		if b = strings.TrimSpace(b); b != "" && b != "*" && ids[b] {
			return true
		}
	}
	return false
}

// Tier returns the administrative tier of p. authenticated is false when the request carries
// no principal (open standalone mode, where the middleware already limits /v1/admin to loopback).
func (a *AdminAuthority) Tier(p Principal, authenticated bool) AdminTier {
	pe := a.engine()
	if !authenticated {
		if pe == nil {
			return TierSuper
		}
		return TierNone
	}
	if a != nil && IsBootstrapAdmin(a.BootstrapAdmins, p) {
		return TierSuper
	}
	if p.AuthMethod == "loopback" || p.AuthMethod == "peer_token" {
		return TierSuper
	}
	if pe == nil {
		// No policy yet: with bootstrap admins configured only they (and loopback) may seed
		// it; without, every authenticated caller is allowed everything, as before.
		if a != nil && len(a.BootstrapAdmins) > 0 {
			return TierNone
		}
		return TierSuper
	}
	if ok, _ := pe.CheckCapability(p, CapPolicyAdmin); ok {
		return TierSuper
	}
	for _, c := range []string{CapPolicyDelegate, CapKeyAdmin, CapAdminKeys} {
		if ok, _ := pe.CheckCapability(p, c); ok {
			return TierDelegated
		}
	}
	// ACL-only policies have no capability tiers: whoever the ACL lets change the policy is a
	// super-admin.
	if len(pe.nexusRules) == 0 {
		if ok, _ := pe.Evaluate(p, http.MethodPut, "/v1/admin/policy"); ok {
			return TierSuper
		}
	}
	return TierNone
}

// IsProtectedIdentity reports whether identity (an API key / principal subject) belongs to the
// super-admin tier, so a delegated admin may not mint, register or revoke its keys: a bootstrap
// admin, a holder of policy:admin or "*", or a holder of any protected capability (node:admin,
// vm:privileged, vm:nested-containers, key:admin, policy:delegate, ...).
func (a *AdminAuthority) IsProtectedIdentity(identity string) bool {
	identity = strings.TrimSpace(identity)
	if identity == "" {
		return false
	}
	p := Principal{Subject: identity, AuthMethod: "apikey"}
	if a != nil && IsBootstrapAdmin(a.BootstrapAdmins, p) {
		return true
	}
	pe := a.engine()
	if pe == nil {
		return false
	}
	if ok, _ := pe.CheckCapability(p, CapPolicyAdmin); ok {
		return true
	}
	for _, c := range protectedCapabilities {
		if ok, _ := pe.CheckCapability(p, c); ok {
			return true
		}
	}
	return false
}

// ErrDelegatedPolicyChange is wrapped by CheckDelegatedPolicyChange refusals.
var ErrDelegatedPolicyChange = errors.New("change reserved for super-admins")

// CheckDelegatedPolicyChange reports whether a delegated operations admin may replace oldRaw
// with newRaw. Delegated admins may edit ordinary nexus rules and groups, but not:
//   - seed the first policy (oldRaw empty),
//   - change acls,
//   - add, remove or change any rule granting "*" or policy:admin (the super-admin rules),
//   - add, remove or change an ordinary rule naming a protected identity or group,
//   - change a group whose name is protected (named by a super-admin rule or a bootstrap admin,
//     or reachable from such a group), or
//   - change the membership of any group a protected identity belongs to,
//   - add, remove or change any rule granting a protected capability (host-share:attach,
//     drive:snapshot-admin, node:admin, vm:privileged, vm:nested-containers, image:import, build:profile,
//     node:operate, key:admin, admin:keys, policy:delegate, device:use or device:delegate), or change a group
//     such a rule names (or a group reachable from it). Delegated admins therefore cannot
//     widen their own tier either,
//   - add, remove or change any rule that applies to an admin of either tier (a holder of "*",
//     policy:admin, policy:delegate, key:admin or admin:keys, a bootstrap admin, or the caller,
//     named by caller: see AdminCallerNames), before or after the change, by name, group,
//     "group:" spelling or "*", nor change a group such an admin belongs to,
//   - turn limits.allow_root on (turning it off stays allowed),
//   - widen the limits a principal some rule already named had (see checkLimitsWiden;
//     narrowing stays allowed, and a newly onboarded principal may get any limits),
//   - add, remove or change a rule granting vm:exec, vm:launch, vm:delete or vm:logs without a
//     vm_scope, change a group it names, or widen the vm_scope an identity or group already
//     had for one of them (a new narrow vm_scope stays allowed), or
//   - change or remove a policy assertion test (adding one stays allowed).
func CheckDelegatedPolicyChange(oldRaw, newRaw []byte, bootstrap, caller []string) error {
	if len(strings.TrimSpace(string(oldRaw))) == 0 {
		return fmt.Errorf("seeding the first policy: %w", ErrDelegatedPolicyChange)
	}
	oldDoc, err := decodePolicyDocument(oldRaw)
	if err != nil {
		return fmt.Errorf("decode active policy: %w", err)
	}
	newDoc, err := decodePolicyDocument(newRaw)
	if err != nil {
		return err
	}
	if canonicalJSON(oldDoc.ACLs) != canonicalJSON(newDoc.ACLs) {
		return fmt.Errorf("acls changed: %w", ErrDelegatedPolicyChange)
	}
	oldSuper, newSuper := superRules(oldDoc), superRules(newDoc)
	if strings.Join(oldSuper, "\n") != strings.Join(newSuper, "\n") {
		return fmt.Errorf("super-admin rules (granting \"*\" or %s) changed: %w", CapPolicyAdmin, ErrDelegatedPolicyChange)
	}

	for _, c := range protectedCapabilities {
		if a, b := rulesGranting(oldDoc, c), rulesGranting(newDoc, c); strings.Join(a, "\n") != strings.Join(b, "\n") {
			return fmt.Errorf("rules granting %s changed: %w", c, ErrDelegatedPolicyChange)
		}
	}
	for _, prefix := range protectedCapabilityPrefixes {
		if a, b := rulesGrantingPrefix(oldDoc, prefix), rulesGrantingPrefix(newDoc, prefix); strings.Join(a, "\n") != strings.Join(b, "\n") {
			return fmt.Errorf("rules granting %s* changed: %w", prefix, ErrDelegatedPolicyChange)
		}
	}

	protected := map[string]bool{}
	for _, r := range oldDoc.Nexus {
		if grantsSuper(r) {
			addNames(protected, r.Principals...)
		}
	}
	addNames(protected, bootstrap...)
	closeOverGroups(protected, oldDoc, newDoc)

	if a, b := rulesNaming(oldDoc, protected), rulesNaming(newDoc, protected); strings.Join(a, "\n") != strings.Join(b, "\n") {
		return fmt.Errorf("rules naming a super-admin changed: %w", ErrDelegatedPolicyChange)
	}
	if g := changedGuardedGroup(protected, true, oldDoc, newDoc); g != "" {
		return fmt.Errorf("group %q is protected (super-admin tier): %w", g, ErrDelegatedPolicyChange)
	}

	// Who holds a protected capability is super-admin tier too, so the groups those
	// rules name may not change either.
	for _, c := range protectedCapabilities {
		holders := map[string]bool{}
		for _, doc := range []PolicyDocument{oldDoc, newDoc} {
			for _, r := range doc.Nexus {
				if !grantsSuper(r) && grantsCapability(r, c) {
					addNames(holders, r.Principals...)
				}
			}
		}
		closeOverGroups(holders, oldDoc, newDoc)
		if g := changedGuardedGroup(holders, false, oldDoc, newDoc); g != "" {
			return fmt.Errorf("group %q grants %s (super-admin tier): %w", g, c, ErrDelegatedPolicyChange)
		}
	}
	if err := checkRule2(oldDoc, newDoc, bootstrap, caller); err != nil {
		return err
	}
	if err := checkAllowRoot(oldDoc, newDoc); err != nil {
		return err
	}
	if err := checkLimitsWiden(oldDoc, newDoc); err != nil {
		return err
	}
	if err := checkVMScopes(oldDoc, newDoc); err != nil {
		return err
	}
	return checkPolicyTests(oldRaw, newRaw)
}

// Strong capabilities that only the super-admin tier may grant.
const (
	// CapNodeAdmin administers a node (and stands in for most narrower capabilities).
	CapNodeAdmin = capNodeAdmin
	// CapImageImport imports container or VM images into a node.
	CapImageImport = "image:import"
	// CapBuildProfile defines or changes build profiles.
	CapBuildProfile = "build:profile"
	// CapNodeOperate runs routine node operations (daemon restart, config reload, cordon,
	// drain) without node:admin's configuration powers.
	CapNodeOperate = "node:operate"
	// CapDeviceAttach attaches host devices to VMs.
	CapDeviceAttach = "device:attach"
)

// protectedCapabilities are the capabilities, besides "*" and policy:admin, that only the
// super-admin tier may grant or widen: a delegated admin may not add, remove or change a
// rule granting one, nor change the groups such rules name. device:use and device:delegate are
// protected because they let their holder lease other identities' devices or act for another
// identity's principal.
var protectedCapabilities = []string{
	CapHostShareAttach,
	CapDriveSnapshotAdmin,
	CapNodeAdmin,
	CapVMPrivileged,
	CapVMNestedContainers,
	CapImageImport,
	CapBuildProfile,
	CapNodeOperate,
	CapKeyAdmin,
	CapAdminKeys,
	CapPolicyDelegate,
	CapDeviceUse,
	CapDeviceDelegate,
	CapDeviceAttach,
	CapJobReadAll,
	CapJobDelegatedRead,
	CapJobAssertProject,
}

// protectedCapabilityPrefixes are families of scoped capabilities (one per project or team)
// that only the super-admin tier may grant or widen, like protectedCapabilities.
var protectedCapabilityPrefixes = []string{CapJobSubmitProjectPrefix, CapJobReadProjectPrefix, CapJobReadTeamPrefix}

// rulesGrantingPrefix returns the canonical rules granting a capability starting with prefix.
func rulesGrantingPrefix(doc PolicyDocument, prefix string) []string {
	var out []string
	for _, r := range doc.Nexus {
		for _, c := range r.Capabilities {
			if strings.HasPrefix(strings.TrimSpace(c), prefix) {
				out = append(out, canonicalRule(r))
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// grantsCapability reports whether rule grants capability c by name.
func grantsCapability(rule NexusPolicyRule, c string) bool {
	for _, have := range rule.Capabilities {
		if strings.TrimSpace(have) == c {
			return true
		}
	}
	return false
}

func addNames(set map[string]bool, names ...string) {
	for _, n := range names {
		if n = normIdentity(n); n != "" && n != "*" {
			set[n] = true
		}
	}
}

// closeOverGroups adds the members of every group in set to set (identities and nested groups
// share one namespace), up to a fixpoint, across docs.
func closeOverGroups(set map[string]bool, docs ...PolicyDocument) {
	for changed := true; changed; {
		changed = false
		for _, doc := range docs {
			// Iterate every group key and compare its normalized name, so padded or
			// "group: x" spellings the policy engine treats as "x" cannot dodge the check.
			for gName, members := range doc.Groups {
				if !set[normIdentity(gName)] {
					continue
				}
				for _, m := range members {
					n := normIdentity(m)
					if n != "" && n != "*" && !set[n] {
						set[n] = true
						changed = true
					}
				}
			}
		}
	}
}

// changedGuardedGroup returns a group that guarded covers (by name, or, with byMember,
// because it lists a guarded member) and whose membership or existence differs between oldDoc and newDoc, or "".
func changedGuardedGroup(guarded map[string]bool, byMember bool, oldDoc, newDoc PolicyDocument) string {
	names := map[string]bool{}
	for n := range oldDoc.Groups {
		names[n] = true
	}
	for n := range newDoc.Groups {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, g := range sorted {
		isGuarded := guarded[normIdentity(g)]
		if !isGuarded && byMember {
			for _, doc := range []PolicyDocument{oldDoc, newDoc} {
				for _, m := range doc.Groups[g] {
					if guarded[normIdentity(m)] {
						isGuarded = true
					}
				}
			}
		}
		if !isGuarded {
			continue
		}
		_, inOld := oldDoc.Groups[g]
		_, inNew := newDoc.Groups[g]
		if inOld != inNew || memberSet(oldDoc.Groups[g]) != memberSet(newDoc.Groups[g]) {
			return g
		}
	}
	return ""
}

// rulesGranting returns the canonical rules granting capability c by name, sorted.
func rulesGranting(doc PolicyDocument, c string) []string {
	var out []string
	for _, r := range doc.Nexus {
		if grantsCapability(r, c) {
			out = append(out, canonicalRule(r))
		}
	}
	sort.Strings(out)
	return out
}

// normIdentity reduces a group key, group member or rule principal to the bare name the
// policy engine resolves it to: surrounding whitespace and one "group:" prefix (itself
// optionally padded) are dropped, so "superadmins ", " group:superadmins" and
// "group: superadmins" all normalize to "superadmins".
func normIdentity(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "group:"))
}

// DecodePolicyDocument decodes a HuJSON policy document without validating it.
func DecodePolicyDocument(raw []byte) (PolicyDocument, error) { return decodePolicyDocument(raw) }

func decodePolicyDocument(raw []byte) (PolicyDocument, error) {
	std, err := hujson.Standardize(append([]byte(nil), raw...))
	if err != nil {
		return PolicyDocument{}, fmt.Errorf("parse hujson policy: %w", err)
	}
	var doc PolicyDocument
	if err := json.Unmarshal(std, &doc); err != nil {
		return PolicyDocument{}, fmt.Errorf("decode policy document: %w", err)
	}
	return doc, nil
}

func grantsSuper(r NexusPolicyRule) bool {
	for _, c := range r.Capabilities {
		if c = strings.TrimSpace(c); c == "*" || c == CapPolicyAdmin {
			return true
		}
	}
	return false
}

func superRules(doc PolicyDocument) []string {
	var out []string
	for _, r := range doc.Nexus {
		if grantsSuper(r) {
			out = append(out, canonicalRule(r))
		}
	}
	sort.Strings(out)
	return out
}

// rulesNaming returns the canonical non-super rules whose principals name a protected identity
// or group, sorted.
func rulesNaming(doc PolicyDocument, protected map[string]bool) []string {
	var out []string
	for _, r := range doc.Nexus {
		if grantsSuper(r) {
			continue
		}
		for _, pr := range r.Principals {
			if protected[normIdentity(pr)] {
				out = append(out, canonicalRule(r))
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// canonicalRule is r's canonical JSON, plus the hardware limits it sets: one set to an
// empty value is left out of the JSON, but still limits the rule.
func canonicalRule(r NexusPolicyRule) string {
	s := canonicalJSON(r)
	if len(r.hardwareFields) > 0 {
		s += " setting " + strings.Join(r.hardwareFields, ", ")
	}
	return s
}

func canonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func memberSet(members []string) string {
	set := map[string]bool{}
	for _, m := range members {
		if m = strings.TrimSpace(m); m != "" {
			set[m] = true
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}
