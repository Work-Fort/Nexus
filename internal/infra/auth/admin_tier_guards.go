// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/tailscale/hujson"
)

// adminCapabilities make their holder an admin of either tier. A delegated admin may not
// change a rule or group that applies to any holder of one (rule 2).
var adminCapabilities = []string{"*", CapPolicyAdmin, CapPolicyDelegate, CapKeyAdmin, CapAdminKeys}

// vmCapabilities act on existing VMs (run commands, start, stop, change, delete, read
// their logs and secrets). Granting one without a vm_scope covers every VM, so only the
// super-admin tier may do that; a narrow vm_scope stays routine.
var vmCapabilities = []string{capVMExec, capVMLaunch, "vm:delete", CapVMLogs}

// AdminCallerNames returns the names a policy rule or group may use for p: its identity, email,
// peer ID and the groups its token carries (in both the bare and "group:" spellings). The
// policy's own groups are added by CheckDelegatedPolicyChange from the documents.
func AdminCallerNames(p Principal) []string {
	ids := (&PolicyEngine{}).expandIdentities(p)
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// checkRule2 refuses a change to any rule or group that applies to an admin of either tier
// (the caller included), before or after the change: rules naming an admin directly, through
// a group (nested or by a "group:" spelling) or by "*", and groups an admin belongs to.
func checkRule2(oldDoc, newDoc PolicyDocument, bootstrap, caller []string) error {
	admins := map[string]bool{}
	everyone := false
	for _, doc := range []PolicyDocument{oldDoc, newDoc} {
		for _, r := range doc.Nexus {
			if !grantsAnyOf(r, adminCapabilities) {
				continue
			}
			for _, p := range r.Principals {
				if strings.TrimSpace(p) == "*" {
					everyone = true
				}
			}
			addNames(admins, r.Principals...)
		}
	}
	addNames(admins, bootstrap...)
	addNames(admins, caller...)
	closeOverGroups(admins, oldDoc, newDoc)

	if everyone {
		// Every identity is an admin, so every rule and group applies to one.
		if canonicalJSON(sortedRules(oldDoc.Nexus)) != canonicalJSON(sortedRules(newDoc.Nexus)) {
			return fmt.Errorf("rules apply to an admin (a rule makes \"*\" an admin): %w", ErrDelegatedPolicyChange)
		}
		if g := changedGroup(func(string) bool { return true }, oldDoc, newDoc); g != "" {
			return fmt.Errorf("group %q applies to an admin (a rule makes \"*\" an admin): %w", g, ErrDelegatedPolicyChange)
		}
		return nil
	}

	applies := groupsContaining(admins, oldDoc, newDoc)
	if a, b := rulesApplying(oldDoc, applies), rulesApplying(newDoc, applies); strings.Join(a, "\n") != strings.Join(b, "\n") {
		return fmt.Errorf("rules applying to an admin changed: %w", ErrDelegatedPolicyChange)
	}
	if g := changedGroup(func(n string) bool { return applies[n] }, oldDoc, newDoc); g != "" {
		return fmt.Errorf("group %q applies to an admin: %w", g, ErrDelegatedPolicyChange)
	}
	return nil
}

// checkAllowRoot refuses turning limits.allow_root on: every rule with allow_root in newDoc
// must be in oldDoc unchanged, and the groups such rules name may only lose members. Turning
// it off (or removing such a rule) stays allowed.
func checkAllowRoot(oldDoc, newDoc PolicyDocument) error {
	isRoot := func(r NexusPolicyRule) bool { return r.Limits.AllowRoot }
	if r := missingFrom(rulesWhere(newDoc, isRoot), rulesWhere(oldDoc, isRoot)); r != "" {
		return fmt.Errorf("turning limits.allow_root on (%s): %w", r, ErrDelegatedPolicyChange)
	}
	holders := map[string]bool{}
	for _, r := range newDoc.Nexus {
		if isRoot(r) {
			addNames(holders, r.Principals...)
		}
	}
	closeOverGroups(holders, oldDoc, newDoc)
	for _, g := range sortedGroupKeys(newDoc) {
		if !holders[normIdentity(g)] {
			continue
		}
		before, existed := oldDoc.Groups[g]
		if !existed {
			return fmt.Errorf("group %q grants limits.allow_root: %w", g, ErrDelegatedPolicyChange)
		}
		was := map[string]bool{}
		for _, m := range before {
			was[strings.TrimSpace(m)] = true
		}
		for _, m := range newDoc.Groups[g] {
			if m = strings.TrimSpace(m); m != "" && !was[m] {
				return fmt.Errorf("adding %q to group %q grants limits.allow_root: %w", m, g, ErrDelegatedPolicyChange)
			}
		}
	}
	return nil
}

// checkVMScopes protects capabilities acting on existing VMs: a rule granting one without a
// vm_scope (which covers every VM) may not be added, removed or changed, nor the groups it
// names; and an identity or group that already had a vm_scope for a capability may not get
// a wider one, by a rule edit or a group membership change. A new narrow grant (an agent's
// own VMs, say) stays routine.
func checkVMScopes(oldDoc, newDoc PolicyDocument) error {
	unscoped := func(r NexusPolicyRule) bool { return r.VMScope == nil && grantsAnyOf(r, vmCapabilities) }
	if a, b := rulesWhere(oldDoc, unscoped), rulesWhere(newDoc, unscoped); strings.Join(a, "\n") != strings.Join(b, "\n") {
		return fmt.Errorf("rules granting %s without a vm_scope changed: %w", strings.Join(vmCapabilities, ", "), ErrDelegatedPolicyChange)
	}
	holders := map[string]bool{}
	for _, doc := range []PolicyDocument{oldDoc, newDoc} {
		for _, r := range doc.Nexus {
			if unscoped(r) {
				addNames(holders, r.Principals...)
			}
		}
	}
	closeOverGroups(holders, oldDoc, newDoc)
	if g := changedGuardedGroup(holders, false, oldDoc, newDoc); g != "" {
		return fmt.Errorf("group %q is granted VM capabilities without a vm_scope: %w", g, ErrDelegatedPolicyChange)
	}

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
		for _, c := range vmCapabilities {
			before := effectiveVMScope(oldDoc, n, c)
			if !before.granted || before.all {
				// A first grant is routine; an unscoped one is checked above.
				continue
			}
			after := effectiveVMScope(newDoc, n, c)
			if w := after.widens(before); w != "" {
				return fmt.Errorf("widening the vm_scope of %s for %q (%s): %w", c, n, w, ErrDelegatedPolicyChange)
			}
		}
	}
	return nil
}

// checkPolicyTests lets a delegated admin add policy assertion tests (the top-level "tests"
// array) but not change or remove any.
func checkPolicyTests(oldRaw, newRaw []byte) error {
	oldTests, err := decodePolicyTests(oldRaw)
	if err != nil {
		return fmt.Errorf("decode active policy tests: %w", err)
	}
	newTests, err := decodePolicyTests(newRaw)
	if err != nil {
		return fmt.Errorf("%w (%w)", err, ErrDelegatedPolicyChange)
	}
	if t := missingFrom(oldTests, newTests); t != "" {
		return fmt.Errorf("policy test changed or removed (%s): %w", t, ErrDelegatedPolicyChange)
	}
	return nil
}

func decodePolicyTests(raw []byte) ([]string, error) {
	std, err := hujson.Standardize(append([]byte(nil), raw...))
	if err != nil {
		return nil, fmt.Errorf("parse hujson policy: %w", err)
	}
	var top struct {
		Tests []json.RawMessage `json:"tests"`
	}
	if err := json.Unmarshal(std, &top); err != nil {
		return nil, fmt.Errorf("decode policy tests: %w", err)
	}
	out := make([]string, 0, len(top.Tests))
	for _, t := range top.Tests {
		var v any
		if err := json.Unmarshal(t, &v); err != nil {
			return nil, fmt.Errorf("decode policy test: %w", err)
		}
		out = append(out, canonicalJSON(v))
	}
	sort.Strings(out)
	return out, nil
}

// vmScopeSet is the VMs an identity may act on with one capability.
type vmScopeSet struct {
	granted, all, self bool
	tags               map[string]bool
}

// widens names what after covers that before did not, or "".
func (after vmScopeSet) widens(before vmScopeSet) string {
	if after.all && !before.all {
		return "all VMs"
	}
	if after.self && !before.self {
		return "owner self"
	}
	tags := make([]string, 0, len(after.tags))
	for t := range after.tags {
		if !before.tags[t] {
			tags = append(tags, t)
		}
	}
	if len(tags) > 0 {
		sort.Strings(tags)
		return "tags " + strings.Join(tags, ", ")
	}
	return ""
}

// effectiveVMScope combines the vm_scopes of every rule in doc that grants c and applies to
// name, directly, through the groups that contain it (transitively) or by "*".
func effectiveVMScope(doc PolicyDocument, name, c string) vmScopeSet {
	in := groupsContaining(map[string]bool{name: true}, doc)
	var s vmScopeSet
	for _, r := range doc.Nexus {
		if !grantsCapability(r, c) || !appliesTo(r, in) {
			continue
		}
		s.granted = true
		if r.VMScope == nil {
			s.all = true
			continue
		}
		if r.VMScope.Owner == ownerSelf {
			s.self = true
		}
		for _, t := range r.VMScope.Tags {
			if s.tags == nil {
				s.tags = map[string]bool{}
			}
			s.tags[t] = true
		}
	}
	return s
}

// groupsContaining returns names plus every group (normalized) that lists one of them as a
// member, transitively, across docs.
func groupsContaining(names map[string]bool, docs ...PolicyDocument) map[string]bool {
	out := make(map[string]bool, len(names))
	for n := range names {
		out[n] = true
	}
	for changed := true; changed; {
		changed = false
		for _, doc := range docs {
			for g, members := range doc.Groups {
				gn := normIdentity(g)
				if gn == "" || out[gn] {
					continue
				}
				for _, m := range members {
					if out[normIdentity(m)] {
						out[gn] = true
						changed = true
						break
					}
				}
			}
		}
	}
	return out
}

// appliesTo reports whether r names "*" or a name in set.
func appliesTo(r NexusPolicyRule, set map[string]bool) bool {
	for _, p := range r.Principals {
		if strings.TrimSpace(p) == "*" || set[normIdentity(p)] {
			return true
		}
	}
	return false
}

// rulesApplying returns the canonical rules applying to a name in set (or to "*"), sorted.
func rulesApplying(doc PolicyDocument, set map[string]bool) []string {
	return rulesWhere(doc, func(r NexusPolicyRule) bool { return appliesTo(r, set) })
}

// rulesWhere returns the canonical rules for which keep is true, sorted.
func rulesWhere(doc PolicyDocument, keep func(NexusPolicyRule) bool) []string {
	var out []string
	for _, r := range doc.Nexus {
		if keep(r) {
			out = append(out, canonicalJSON(r))
		}
	}
	sort.Strings(out)
	return out
}

func sortedRules(rules []NexusPolicyRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, canonicalJSON(r))
	}
	sort.Strings(out)
	return out
}

// missingFrom returns an entry of want (sorted) that has (sorted) lacks, counting repeats, or "".
func missingFrom(want, has []string) string {
	count := map[string]int{}
	for _, h := range has {
		count[h]++
	}
	for _, w := range want {
		if count[w] == 0 {
			return w
		}
		count[w]--
	}
	return ""
}

// changedGroup returns a group key whose normalized name guarded covers and whose membership
// or existence differs between oldDoc and newDoc, or "".
func changedGroup(guarded func(string) bool, oldDoc, newDoc PolicyDocument) string {
	keys := map[string]bool{}
	for _, doc := range []PolicyDocument{oldDoc, newDoc} {
		for g := range doc.Groups {
			keys[g] = true
		}
	}
	sorted := make([]string, 0, len(keys))
	for g := range keys {
		sorted = append(sorted, g)
	}
	sort.Strings(sorted)
	for _, g := range sorted {
		if !guarded(normIdentity(g)) {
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

func sortedGroupKeys(doc PolicyDocument) []string {
	out := make([]string, 0, len(doc.Groups))
	for g := range doc.Groups {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// grantsAnyOf reports whether r grants one of caps by name.
func grantsAnyOf(r NexusPolicyRule, caps []string) bool {
	for _, c := range caps {
		if grantsCapability(r, c) {
			return true
		}
	}
	return false
}
