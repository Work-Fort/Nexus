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
	// CapPolicyAdmin marks a protected super-admin: grants every capability, like "*", and may
	// change any part of the policy.
	CapPolicyAdmin = "policy:admin"
	// CapPolicyDelegate marks a delegated operations admin: grants every capability except "*"
	// and policy:admin, later ones included, on every resource. It may do everything a
	// super-admin may except grant, change or revoke super-admin rights.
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

// IsProtectedIdentity reports whether identity (an API key / principal subject) is a super-admin,
// so a delegated admin may not mint, register or revoke its keys: a bootstrap admin or a holder
// of policy:admin or "*". Holders of any other capability are not protected.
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
	ok, _ := pe.CheckCapability(p, CapPolicyAdmin) // "*" implies it
	return ok
}

// AdminCallerNames returns the names a policy rule or group may use for p: its identity, email,
// peer ID and the groups its token carries (in both the bare and "group:" spellings).
func AdminCallerNames(p Principal) []string {
	ids := (&PolicyEngine{}).expandIdentities(p)
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ErrDelegatedPolicyChange is wrapped by CheckDelegatedPolicyChange refusals.
var ErrDelegatedPolicyChange = errors.New("change reserved for super-admins")

// CheckDelegatedPolicyChange reports whether a delegated operations admin may replace oldRaw
// with newRaw. The single boundary is super-admin rights: everything else in the policy
// (every other capability, scopes, limits, tests, acls, their own rules) is theirs to edit.
// Refused are only:
//   - adding, removing or changing a rule granting "*" or policy:admin (a super-admin rule),
//   - adding, removing or changing a rule naming a super-admin principal or group: one named by
//     a super-admin rule or a bootstrap admin, or reachable from such a group,
//   - changing such a group, or any group listing a super-admin, and
//   - changing who an ACL-only policy makes super-admin (see checkACLOnlySuper).
//
// An empty oldRaw is an empty policy: a delegated admin may seed one that has no super-admin
// rules and names no bootstrap admin. The caller's names don't matter to the boundary: a
// delegated admin may edit rules and groups that apply to itself.
func CheckDelegatedPolicyChange(oldRaw, newRaw []byte, bootstrap, _ []string) error {
	var oldDoc PolicyDocument
	if len(strings.TrimSpace(string(oldRaw))) > 0 {
		var err error
		if oldDoc, err = decodePolicyDocument(oldRaw); err != nil {
			return fmt.Errorf("decode active policy: %w", err)
		}
	}
	newDoc, err := decodePolicyDocument(newRaw)
	if err != nil {
		return err
	}
	if err := checkACLOnlySuper(oldDoc, newDoc); err != nil {
		return err
	}
	if strings.Join(superRules(oldDoc), "\n") != strings.Join(superRules(newDoc), "\n") {
		return fmt.Errorf("super-admin rules (granting \"*\" or %s) changed: %w", CapPolicyAdmin, ErrDelegatedPolicyChange)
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
	if g := changedProtectedGroup(protected, oldDoc, newDoc); g != "" {
		return fmt.Errorf("group %q is protected (super-admin tier): %w", g, ErrDelegatedPolicyChange)
	}
	return nil
}

// checkACLOnlySuper guards policies without nexus rules, where whoever an acl lets PUT the
// policy is a super-admin (see Tier). Making a policy ACL-only is refused even when its acls
// stay as they are: a delegated admin may have widened those earlier, while nexus rules made
// them harmless. An ACL-only policy may not change its acls or gain nexus rules, which would
// take those rights away. With nexus rules before and after, acls grant no tier and are free
// to edit.
func checkACLOnlySuper(oldDoc, newDoc PolicyDocument) error {
	oldOnly := len(oldDoc.Nexus) == 0 && len(oldDoc.ACLs) > 0
	newOnly := len(newDoc.Nexus) == 0 && len(newDoc.ACLs) > 0
	switch {
	case oldOnly != newOnly:
		return fmt.Errorf("switching to or from an acl-only policy, whose acls decide who is super-admin: %w", ErrDelegatedPolicyChange)
	case newOnly && canonicalJSON(oldDoc.ACLs) != canonicalJSON(newDoc.ACLs):
		return fmt.Errorf("acls of an acl-only policy, which decide who is super-admin, changed: %w", ErrDelegatedPolicyChange)
	}
	return nil
}

// Node and build administration capabilities. Any admin may grant them.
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

// knownCapabilities are the capability names the policy engine checks, besides "*". Scoped job
// capabilities (job:submit:project:<id> and the like) are families, not listed.
var knownCapabilities = []string{
	CapPolicyAdmin,
	CapPolicyDelegate,
	CapKeyAdmin,
	CapAdminKeys,
	CapNodeAdmin,
	CapNodeOperate,
	CapHostShareAttach,
	CapDriveSnapshotAdmin,
	capDriveCreate,
	CapVMPrivileged,
	CapVMNestedContainers,
	capVMLaunch,
	capVMExec,
	"vm:delete",
	CapVMLogs,
	CapVMRead,
	CapVMMetrics,
	CapVMPreview,
	CapImageImport,
	"build:submit",
	CapBuildProfile,
	CapDeviceUse,
	CapDeviceDelegate,
	CapDeviceAttach,
	CapJobReadAll,
	CapJobDelegatedRead,
	CapJobAssertProject,
}

// KnownCapabilities returns every capability name the policy engine checks, sorted, with
// "*" first.
func KnownCapabilities() []string {
	out := append([]string(nil), knownCapabilities...)
	sort.Strings(out)
	return append([]string{"*"}, out...)
}

// ProtectedCapabilities returns the capabilities, besides "*" and policy:admin, that only a
// super-admin may grant: none, by design. A super-admin differs from a delegated admin only in
// granting and revoking super-admin rights.
func ProtectedCapabilities() []string { return nil }

// IsProtectedCapability reports whether only a super-admin may grant c: "*" and policy:admin,
// the two that make their holder a super-admin.
func IsProtectedCapability(c string) bool { return c == "*" || c == CapPolicyAdmin }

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

// changedProtectedGroup returns a group that is protected, by its own name or because it lists a
// protected member, and whose membership or existence differs between oldDoc and newDoc, or "".
func changedProtectedGroup(protected map[string]bool, oldDoc, newDoc PolicyDocument) string {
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
		isProtected := protected[normIdentity(g)]
		if !isProtected {
			for _, doc := range []PolicyDocument{oldDoc, newDoc} {
				for _, m := range doc.Groups[g] {
					if protected[normIdentity(m)] {
						isProtected = true
					}
				}
			}
		}
		if !isProtected {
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

// normIdentity reduces a group key, group member or rule principal to the bare name the
// policy engine resolves it to: surrounding whitespace and every "group:" prefix (each
// optionally padded) are dropped, so "superadmins ", " group:superadmins" and
// "group: superadmins" all normalize to "superadmins". So does "group:group:superadmins": the
// engine also knows members of a group with that key as "group:superadmins".
func normIdentity(s string) string {
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "group:") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "group:"))
	}
	return s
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
