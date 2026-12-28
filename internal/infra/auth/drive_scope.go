// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// DriveAccess is the set of drives a caller may act on. A rule's vm_scope
// covers a drive as it covers a VM, by the drive's owner and tags. A drive
// without an owner belongs to the operator: only exempt callers reach it. The
// zero value is no drive.
type DriveAccess struct {
	operator bool
	vms      VMAccess
}

// AllDrives is access to every drive, unowned ones included.
func AllDrives() DriveAccess { return DriveAccess{operator: true, vms: AllVMs()} }

// Operator reports whether a covers every drive, unowned ones included.
func (a DriveAccess) Operator() bool { return a.operator }

// Any reports whether a may cover some drive.
func (a DriveAccess) Any() bool {
	return a.operator || a.vms.all || a.vms.subject != "" || len(a.vms.tags) > 0
}

// Allows reports whether a covers a drive with this owner and these tags.
func (a DriveAccess) Allows(owner string, tags []string) bool {
	if a.operator {
		return true
	}
	if strings.TrimSpace(owner) == "" {
		return false
	}
	return a.vms.Allows(owner, tags)
}

// isOperator reports whether no scope limits p for drives: the local host,
// cluster peers, every caller when the policy has no nexus rules, and anyone a
// rule grants "*" or node:admin.
func (e *PolicyEngine) isOperator(p Principal) bool {
	if e.scopeExempt(p, func(rule NexusPolicyRule) bool { return rule.VMScope != nil }) {
		return true
	}
	identities := e.expandIdentities(p)
	for _, rule := range e.nexusRules {
		if grantsAll(rule) && matchSrc(rule.Principals, identities) {
			return true
		}
	}
	return false
}

// DriveAccess returns the drives on which p may perform an action that needs
// any of caps, once the request itself was admitted. A nil engine (no policy)
// allows every drive.
func (e *PolicyEngine) DriveAccess(p Principal, caps ...string) DriveAccess {
	if e == nil || e.isOperator(p) {
		return AllDrives()
	}
	return DriveAccess{vms: e.VMActionAccess(p, caps...)}
}

// IsDriveOperator reports whether p may assign drives' owners and tags.
func (e *PolicyEngine) IsDriveOperator(p Principal) bool {
	return e == nil || e.isOperator(p)
}

// CheckNewDrive reports whether p may create a drive with this owner and these
// tags: it must lie within p's drive:create scope, and may carry a protected
// tag only if that scope names the tag.
func (e *PolicyEngine) CheckNewDrive(p Principal, owner string, tags []string) error {
	if e == nil || e.isOperator(p) {
		return nil
	}
	if strings.TrimSpace(owner) == "" {
		return errors.New("a new drive needs an owner")
	}
	if !e.VMActionAccess(p, capDriveCreate).Allows(owner, tags) {
		return errors.New("the new drive would be outside your vm_scope")
	}
	granted := e.VMGrantedAccess(p, capDriveCreate)
	for _, tag := range tags {
		if e.protectsTag(tag) && !granted.All() && !granted.NamesTag(tag) {
			return fmt.Errorf("tag %q is protected by a vm_scope", tag)
		}
	}
	return nil
}

const capDriveCreate = "drive:create"

// CapDriveSnapshotAdmin allows deleting drive snapshots, changing their
// expiry, and managing snapshot schedules and snapshot space. It is a
// protected capability: only the super-admin tier may put it into a rule
// (CheckDelegatedPolicyChange). "*" and node:admin imply it.
const CapDriveSnapshotAdmin = domain.CapDriveSnapshotAdmin

// DriveSnapshotAdminAccess returns the drives whose snapshots p may delete or
// whose snapshot expiry p may change. Unlike DriveAccess it needs a rule that
// actually grants drive:snapshot-admin: being admitted by an acl is not
// enough. Operators (see isOperator) reach every drive.
func (e *PolicyEngine) DriveSnapshotAdminAccess(p Principal) DriveAccess {
	if e == nil || e.isOperator(p) {
		return AllDrives()
	}
	return DriveAccess{vms: e.VMGrantedAccess(p, CapDriveSnapshotAdmin)}
}

// CoversDriveSelector reports whether a covers every drive a snapshot
// schedule selector names: drives with this owner, drives carrying one of
// these tags, or every drive when all is set. Owner and tags must each lie
// within the scope; a selector without them (all) needs an unscoped rule.
// A selector naming one drive is checked with Allows on that drive instead.
func (a DriveAccess) CoversDriveSelector(owner string, tags []string, all bool) bool {
	if a.operator {
		return true
	}
	if a.vms.all {
		return true
	}
	owner = strings.TrimSpace(owner)
	if all || (owner == "" && len(tags) == 0) {
		return false
	}
	if owner != "" && owner != a.vms.subject {
		return false
	}
	for _, tag := range tags {
		if !a.vms.NamesTag(tag) {
			return false
		}
	}
	return true
}

// TouchesDriveSelector reports whether a schedule selector with this owner,
// these tags or all set may cover some drive within a: the caller may then
// read the schedule.
func (a DriveAccess) TouchesDriveSelector(owner string, tags []string, all bool) bool {
	if a.operator || a.vms.all || all {
		return true
	}
	if owner = strings.TrimSpace(owner); owner != "" && owner == a.vms.subject {
		return true
	}
	return slices.ContainsFunc(tags, a.vms.NamesTag)
}
