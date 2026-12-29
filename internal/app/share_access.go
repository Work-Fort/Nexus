// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// callerShareAccess returns the restricted host share entries the caller may
// attach. Steps of an action that was already authorized, the local host and
// every caller without a policy in force may attach all of them.
func (s *VMService) callerShareAccess(ctx context.Context) domain.HostShareAccess {
	p, pe := s.CallerPolicy(ctx)
	return pe.HostShareAccess(p)
}

// importShareAccess returns the restricted host share entries an import may
// attach. A cluster peer imports on a migration, for the VM's owner, so the
// owner from the manifest is checked by name; an owner-less VM is exempt. Any
// other caller is checked itself.
func importShareAccess(pe domain.AppPolicy, p domain.Principal, remote bool, manifestOwner string) domain.HostShareAccess {
	if remote && p.IsClusterPeer() {
		return pe.HostShareAccessForOwner(manifestOwner)
	}
	return pe.HostShareAccess(p)
}

// checkShareAttach refuses with ErrShareNotPermitted when an entry of entries
// names a restricted share of this node that access doesn't cover. Entries of
// unknown or unrestricted shares are left to the usual checks. It runs before
// anything looks at the host, so a refused caller learns nothing about the
// directories below a share. The error names the entry, never a host path.
func (s *VMService) checkShareAttach(access domain.HostShareAccess, entries []string) error {
	if refused := s.refusedShares(access, entries); len(refused) > 0 {
		return fmt.Errorf("host share %q is restricted: attaching it needs the %s permission for it: %w", refused[0], domain.CapHostShareAttach, domain.ErrShareNotPermitted)
	}
	return nil
}

// refusedShares returns the entries of entries, trimmed and without
// duplicates, that name a restricted share of this node that access doesn't
// cover.
func (s *VMService) refusedShares(access domain.HostShareAccess, entries []string) []string {
	if access.All() || len(entries) == 0 {
		return nil
	}
	byName := s.hostShareAllowlist()
	seen := make(map[string]bool, len(entries))
	var refused []string
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" || seen[entry] {
			continue
		}
		seen[entry] = true
		name, _, _ := strings.Cut(entry, "/")
		if sh, ok := byName[name]; !ok || !sh.Restricted || access.Allows(entry) {
			continue
		}
		refused = append(refused, entry)
	}
	return refused
}

// hostShareStartCheck is the daemon's host-share-start-check mode.
func (s *VMService) hostShareStartCheck() domain.HostShareStartCheckMode {
	if s.config.HostShareStartCheck == domain.HostShareStartCheckEnforce {
		return domain.HostShareStartCheckEnforce
	}
	return domain.HostShareStartCheckWarn
}

// checkOwnerShares re-checks vm's restricted host share entries against its
// owner, by name, with the policy in force now: a grant may have been revoked
// since the share was attached. It looks only at the configured allowlist,
// never at the host. Unrestricted entries are never refused.
//
// Under warn a VM without an owner is exempt, refused entries are logged one
// warning each (never the host path) and nil is returned. Under enforce it
// fails closed and refuses with ErrShareNotPermitted when a restricted entry
// isn't covered: a missing owner, an owner that is a pattern ("*", "group:...")
// rather than a subject, an owner without a covering host-share:attach grant,
// and every owner when no policy or no nexus rule is in force.
func (s *VMService) checkOwnerShares(vm *domain.VM) error {
	if vm == nil || len(vm.Shares) == 0 {
		return nil
	}
	owner := strings.TrimSpace(vm.Owner)
	if s.hostShareStartCheck() == domain.HostShareStartCheckEnforce {
		refused := s.refusedShares(s.currentPolicy().HostShareAccessForOwnerEnforced(owner), vm.Shares)
		if len(refused) == 0 {
			return nil
		}
		if owner == "" {
			return fmt.Errorf("host share %q is restricted and the VM has no owner to hold the %s permission for it; detach it: %w",
				refused[0], domain.CapHostShareAttach, domain.ErrShareNotPermitted)
		}
		return fmt.Errorf("host share %q is restricted and the VM's owner %q does not have the %s permission for it; detach it or grant it: %w",
			refused[0], owner, domain.CapHostShareAttach, domain.ErrShareNotPermitted)
	}
	if owner == "" {
		return nil
	}
	refused := s.refusedShares(s.currentPolicy().HostShareAccessForOwner(owner), vm.Shares)
	for _, entry := range refused {
		log.Warn("VM owner is not granted a restricted host share it has; refused under host-share-start-check: enforce",
			"vm", vm.ID, "name", vm.Name, "owner", owner, "share", entry)
	}
	return nil
}

// checkResultingOwnerShares refuses, under host-share-start-check: enforce,
// shares that a VM owned by owner would end up with but owner may not have
// (see checkOwnerShares). Create, import and a change of shares call it
// before anything looks at the host, is persisted or is mounted. Under warn it
// does nothing: the start of the VM warns.
func (s *VMService) checkResultingOwnerShares(owner string, shares []string) error {
	if s.hostShareStartCheck() != domain.HostShareStartCheckEnforce {
		return nil
	}
	return s.checkOwnerShares(&domain.VM{Owner: owner, Shares: shares})
}

// addedShares returns the entries of requested that current lacks: those a
// change of a VM's shares adds. Entries the VM already has need no check, so a
// caller can still remove shares or keep the ones it has.
func addedShares(current, requested []string) []string {
	have := make(map[string]bool, len(current))
	for _, entry := range current {
		have[strings.TrimSpace(entry)] = true
	}
	var added []string
	for _, raw := range requested {
		if entry := strings.TrimSpace(raw); entry != "" && !have[entry] {
			added = append(added, entry)
		}
	}
	return added
}
