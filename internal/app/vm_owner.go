// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ownerIsSubject reports whether owner names one concrete principal, not
// nobody, everyone ("*") or a group pattern.
func ownerIsSubject(owner string) bool {
	if owner == "" || owner != strings.TrimSpace(owner) {
		return false
	}
	if owner == "*" || strings.ContainsAny(owner, "*?") {
		return false
	}
	return !strings.HasPrefix(owner, "group:")
}

// SetVMOwner hands a stopped VM to owner in place, keeping its ID, tags,
// drives, shares and node. Only an operator may ("*" or node:admin, the
// local host or a cluster peer). expected must be the VM's stored owner ("" for
// a VM without one); any other value is refused with ErrConflict and changes
// nothing, also when the VM already belongs to owner (read the VM again after a
// lost answer). With expected == owner the VM is returned as it is, charging
// no quota, and its record is reported to the cluster again, so a retry after a
// failed cluster sync converges. A VM that isn't stopped is refused first.
//
// Nothing is transferred implicitly: every attached drive must already be
// usable by owner, credential-protected drives stay bound to the VM (owner
// gains no right over the drive itself), and every restricted host share must
// be granted to owner, also under host-share-start-check: warn.
func (s *VMService) SetVMOwner(ctx context.Context, ref, owner, expected string) (*domain.VM, error) {
	p, pe := s.CallerPolicy(ctx)
	if !pe.IsDriveOperator(p) {
		return nil, fmt.Errorf("reassigning a VM's owner needs \"*\" or node:admin: %w", domain.ErrForbidden)
	}
	if !ownerIsSubject(owner) {
		return nil, fmt.Errorf("owner must name one principal (not empty, \"*\" or a group): %w", domain.ErrValidation)
	}
	vm, err := s.store.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	// Nothing may start or migrate the VM while its owner changes.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.checkHeld(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	// The state comes first: nothing about a running, paused or migrating VM
	// is answered with success, a no-op included.
	if vm.State != domain.VMStateStopped && vm.State != domain.VMStateCreated {
		return nil, fmt.Errorf("vm must be stopped to change its owner: %w", domain.ErrInvalidState)
	}
	if vm.Draining() || vm.Paused {
		return nil, fmt.Errorf("vm must be stopped to change its owner: %w", domain.ErrInvalidState)
	}
	// A stale expected owner is refused, also when the VM already has owner
	// (a retry after a lost answer reads the VM again).
	if vm.Owner != expected {
		return nil, fmt.Errorf("VM %s is owned by %q, not the expected %q; read it again: %w",
			vm.Name, vm.Owner, expected, domain.ErrConflict)
	}
	if vm.Owner == owner {
		// Nothing to change (expected == owner): report the record to the
		// cluster again, so a retry after a failed sync converges, and charge
		// no quota.
		if err := s.propagateOwner(ctx, vm); err != nil {
			return nil, err
		}
		return s.visible(ctx, vm), nil
	}
	if err := s.checkOwnerDrives(ctx, pe, vm, owner); err != nil {
		return nil, err
	}
	// Fail closed whatever host-share-start-check says: the operator narrows
	// the shares while the VM is stopped, then transfers it.
	if refused := s.refusedShares(s.currentPolicy().HostShareAccessForOwnerEnforced(owner), vm.Shares); len(refused) > 0 {
		return nil, fmt.Errorf("host share %q is restricted and %q does not have the %s permission for it; detach it first: %w",
			refused[0], owner, domain.CapHostShareAttach, domain.ErrShareNotPermitted)
	}

	// Check and write under quotaMu, against the new owner's limits, so that
	// concurrent creates and transfers count this VM exactly once.
	if err := s.storeOwner(ctx, pe, vm, expected, owner); err != nil {
		return nil, err
	}
	old := vm.Owner
	vm.Owner = owner
	s.cancelRestart(vm.ID)
	log.Info("vm owner reassigned", "id", vm.ID, "name", vm.Name, "old_owner", old, "new_owner", owner,
		"principal", principalName(ctx))
	if err := s.propagateOwner(ctx, vm); err != nil {
		return nil, err
	}
	return s.visible(ctx, vm), nil
}

// storeOwner checks vm against owner's quotas and writes the new owner, both
// while holding s.quotaMu.
func (s *VMService) storeOwner(ctx context.Context, pe domain.AppPolicy, vm *domain.VM, expected, owner string) error {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if pe.Bound() {
		target := domain.Principal{Subject: owner}
		params := domain.CreateVMParams{Cores: vm.Cores, MemoryMiB: vm.MemoryMiB, RootSize: vm.RootSize, Tags: vm.Tags, AllowRoot: vm.AllowRoot}
		limits, err := s.enforceVMPolicyQuotas(ctx, pe, target, params)
		if err != nil {
			return err
		}
		if vm.AllowRoot && !limits.AllowRoot {
			return fmt.Errorf("policy does not allow root VMs for %q: %w", owner, domain.ErrForbidden)
		}
		if domain.HasTag(vm.Tags, domain.TagReserveMemory) && !limits.AllowDoNotReap {
			return fmt.Errorf("policy does not allow tag %q for %q: %w", domain.TagReserveMemory, owner, domain.ErrForbidden)
		}
		if domain.HasTag(vm.Tags, domain.TagDoNotReap) {
			if err := s.enforcePersistentPolicy(ctx, limits, owner, vm.ID, vm.Cores, vm.MemoryMiB); err != nil {
				return err
			}
		}
		// The new owner must be granted the VM's hardware itself.
		// Its declared device classes count as well as its attached devices.
		classes, err := s.vmAllHardwareClasses(ctx, vm)
		if err != nil {
			return err
		}
		if err := s.checkHardwarePolicy(domain.WithPrincipal(ctx, target), pe, hardwareCheck{
			owner: owner, vmID: vm.ID, persistent: domain.HasTag(vm.Tags, domain.TagDoNotReap), classes: classes,
		}); err != nil {
			return err
		}
	}
	ok, err := s.store.SetOwnerIf(ctx, vm.ID, expected, owner)
	if err != nil {
		return fmt.Errorf("store vm owner: %w", err)
	}
	if !ok {
		return fmt.Errorf("VM %s changed while its owner was being set; read it again: %w", vm.Name, domain.ErrConflict)
	}
	return nil
}

// checkOwnerDrives refuses the transfer when owner could not use a drive
// attached to vm under its binding. A credential-protected drive stays bound to
// the VM, so it needs no grant, but only when it is bound to this VM alone and
// read-only; anything else is refused before the VM changes.
func (s *VMService) checkOwnerDrives(ctx context.Context, pe domain.AppPolicy, vm *domain.VM, owner string) error {
	if s.driveStore == nil {
		return nil
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vm.ID)
	if err != nil {
		return fmt.Errorf("list drives of VM %s: %w", vm.ID, err)
	}
	access := pe.DriveAccess(domain.Principal{Subject: owner}, driveVMCaps...)
	for _, d := range drives {
		if d.CredentialProtected {
			a, attached := d.Attachment(vm.ID)
			if !attached || !a.ReadOnly || len(d.Attachments) != 1 || d.CredentialVMID != vm.ID {
				return fmt.Errorf("drive %q is credential-protected and not bound to VM %s alone, read-only: %w",
					d.Name, vm.Name, domain.ErrForbidden)
			}
			continue
		}
		if !access.Allows(d.Owner, d.Tags) {
			return fmt.Errorf("drive %q is attached to VM %s and outside what %q may use; detach it or reassign it first: %w",
				d.Name, vm.Name, owner, domain.ErrForbidden)
		}
	}
	return nil
}

// propagateOwner reports vm's record to the cluster synchronously. Unlike
// syncVM it never treats a failed report as done, nor a queued outbox entry:
// the entry is queued for background recovery and ErrUnavailable returned, so
// the caller retries (with expected == owner, which SetVMOwner answers without
// charging quota again). The
// change itself is fenced locally already: this node is the VM's authority, and
// every request for the VM is checked here against the stored owner.
func (s *VMService) propagateOwner(ctx context.Context, vm *domain.VM) error {
	s.syncMu.RLock()
	cs := s.clusterSync
	nid := s.config.NodeID
	s.syncMu.RUnlock()
	if cs == nil {
		return nil
	}
	cp := *vm
	if cp.NodeID == "" {
		cp.NodeID = nid
	}
	if err := cs.SyncVM(ctx, &cp); err != nil {
		log.Warn("cluster sync of vm owner failed", "vm", vm.ID, "err", err)
		// Queue it for the background retry too, but an entry in the outbox
		// is not convergence: the caller still hears that it failed.
		s.enqueueOutbox(ctx, outboxVMKey+vm.ID)
		return fmt.Errorf("owner of VM %s is set on its node, but the cluster could not be told; retry: %w", vm.Name, domain.ErrUnavailable)
	}
	return nil
}
