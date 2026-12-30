// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// CapHostShareAttach allows attaching a restricted host share to a VM. It is
// needed in addition to vm:launch on the VM, and only for shares the operator
// marked restricted. Anyone with vm:exec on a VM can use its shares.
const CapHostShareAttach = domain.CapHostShareAttach

// ShareScope limits the host-share:attach capability of a nexus rule to some
// host shares. Each entry is "<share>", which covers the share's root and every
// subpath, or "<share>/<subpath>", which covers that subpath and everything
// below it.
type ShareScope struct {
	Shares []string `json:"shares"`
}

// UnmarshalJSON rejects anything but a scope that names shares, so that a
// mistake never reads as "all shares".
func (s *ShareScope) UnmarshalJSON(raw []byte) error {
	var in struct {
		Shares []string `json:"shares"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("share_scope: %w", err)
	}
	if len(in.Shares) == 0 {
		return errors.New("share_scope.shares must name at least one host share")
	}
	for _, entry := range in.Shares {
		if _, _, err := domain.SplitHostShareEntry(entry); err != nil {
			return fmt.Errorf("share_scope.shares: invalid entry %q: %w", entry, err)
		}
	}
	*s = ShareScope{Shares: in.Shares}
	return nil
}

// checkShareScope rejects a share_scope on a rule whose capabilities it can't limit.
func checkShareScope(rule NexusPolicyRule) error {
	switch {
	case rule.ShareScope == nil:
		return nil
	case grantsAll(rule):
		return fmt.Errorf("share_scope cannot limit \"*\" or %q; grant them in a rule of their own", capNodeAdmin)
	case !slices.Contains(rule.Capabilities, CapHostShareAttach):
		return fmt.Errorf("share_scope limits only %q, which the rule does not grant", CapHostShareAttach)
	}
	return nil
}

// grantsShareAttach reports whether rule grants host-share:attach by name.
// "*" and node:admin are not counted: they are already super-admin or admin
// grants of their own.
func grantsShareAttach(rule NexusPolicyRule) bool {
	return slices.ContainsFunc(rule.Capabilities, func(c string) bool {
		return strings.TrimSpace(c) == CapHostShareAttach
	})
}

// HostShareAccess is the set of restricted host share entries a caller may
// attach. The zero value is none.
type HostShareAccess struct {
	all    bool
	grants [][]string // each: share name followed by subpath segments
}

// AllHostShares is access to every host share.
func AllHostShares() HostShareAccess { return HostShareAccess{all: true} }

// All reports whether a covers every host share entry.
func (a HostShareAccess) All() bool { return a.all }

// Allows reports whether a covers entry, "<share>" or "<share>/<subpath>".
// Matching is by path segment: a grant of "accounts/team-a" covers
// "accounts/team-a" and "accounts/team-a/x" but not "accounts/team-ab" or
// "accounts". A malformed entry is never covered by a scoped grant.
func (a HostShareAccess) Allows(entry string) bool {
	if a.all {
		return true
	}
	name, sub, err := domain.SplitHostShareEntry(entry)
	if err != nil {
		return false
	}
	want := append([]string{name}, sub...)
	return slices.ContainsFunc(a.grants, func(g []string) bool {
		return len(g) <= len(want) && slices.Equal(g, want[:len(g)])
	})
}

// Grants lists the scoped grants, "<share>" or "<share>/<subpath>", sorted and
// without duplicates. Empty for All.
func (a HostShareAccess) Grants() []string {
	out := make([]string, 0, len(a.grants))
	for _, g := range a.grants {
		out = append(out, strings.Join(g, "/"))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Shares lists the scoped grants, sorted, joined by ", ". Empty for All.
func (a HostShareAccess) Shares() string {
	return strings.Join(a.Grants(), ", ")
}

// HostShareAccess returns the restricted host share entries p may attach. A
// caller may attach everything when it is scope-exempt (no policy, no nexus
// rules, the local host or a cluster peer), or a rule matching it grants "*",
// node:admin or host-share:attach without a share_scope. Otherwise it may
// attach what the share_scopes of the rules granting it host-share:attach
// cover, combined. An acl rule grants nothing here.
func (e *PolicyEngine) HostShareAccess(p Principal) HostShareAccess {
	if e.scopeExempt(p, func(rule NexusPolicyRule) bool { return rule.ShareScope != nil }) {
		return AllHostShares()
	}
	return e.hostShareAccess(e.expandIdentities(p))
}

// HostShareAccessForOwner returns the restricted host share entries the VM
// owner owner may attach, evaluated by name: the owner's subject plus the
// policy groups that list it. Groups that only come from a credential (an OIDC
// groups claim, certificate groups) are not known here, so grants that must
// hold for an owner name the subject or a policy group. A VM without an owner
// is exempt, as is everyone when no policy or no nexus rule is in force.
func (e *PolicyEngine) HostShareAccessForOwner(owner string) HostShareAccess {
	owner = strings.TrimSpace(owner)
	if e == nil || len(e.nexusRules) == 0 || owner == "" {
		return AllHostShares()
	}
	return e.hostShareAccess(e.expandIdentities(Principal{Subject: owner}))
}

// HostShareAccessForOwnerEnforced is HostShareAccessForOwner for
// host-share-start-check: enforce, and fails closed instead of exempting: a
// missing owner, an owner that is not a subject but a pattern ("*" or a
// "group:" name, which would otherwise match wildcard or group rules), and
// every owner when no policy or no nexus rule is in force get no restricted
// share. A known owner gets what HostShareAccessForOwner gives it.
func (e *PolicyEngine) HostShareAccessForOwnerEnforced(owner string) HostShareAccess {
	owner = strings.TrimSpace(owner)
	if e == nil || len(e.nexusRules) == 0 || !ownerIsSubject(owner) {
		return HostShareAccess{}
	}
	return e.hostShareAccess(e.expandIdentities(Principal{Subject: owner}))
}

// ownerIsSubject reports whether owner can name a subject: it is not empty and
// not a principal pattern ("*" or a "group:" name).
func ownerIsSubject(owner string) bool {
	return owner != "" && owner != "*" && !strings.HasPrefix(owner, "group:")
}

func (e *PolicyEngine) hostShareAccess(identities map[string]bool) HostShareAccess {
	var a HostShareAccess
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		if grantsAll(rule) {
			return AllHostShares()
		}
		if !grantsShareAttach(rule) {
			continue
		}
		if rule.ShareScope == nil {
			return AllHostShares()
		}
		for _, entry := range rule.ShareScope.Shares {
			name, sub, err := domain.SplitHostShareEntry(entry)
			if err != nil {
				continue // rejected at parse time
			}
			a.grants = append(a.grants, append([]string{name}, sub...))
		}
	}
	return a
}
