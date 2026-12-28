// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Credential custody. A drive that holds, held or is about to hold a private
// key is marked protected, durably, before the key is made, and stays so
// until the drive is deleted. A protected drive never leaves this node in any
// form (no snapshot, clone, export, cold tier or migration) and mounts
// read-only in the one VM it is bound to. A replacement VM needs a new drive
// and a fresh enrollment.
//
// Lock order: VM lock, then the drive's custody lock, then its tier lock.

// ErrCredentialProtected is a refusal of an operation on a protected drive.
var ErrCredentialProtected = fmt.Errorf("drive holds a credential: %w", domain.ErrInvalidState)

// lockCustody takes the custody locks of the drives in ids, in a fixed
// order, and returns their unlock.
func (s *VMService) lockCustody(ids ...string) func() {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	unlocks := make([]func(), 0, len(ids))
	for _, id := range ids {
		unlocks = append(unlocks, s.custodyLocks.lock(id))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
}

// refuseProtected fails when d is credential protected.
func refuseProtected(d *domain.Drive, op string) error {
	if d != nil && d.CredentialProtected {
		return fmt.Errorf("%s drive %q: %w", op, d.Name, ErrCredentialProtected)
	}
	return nil
}

// refuseProtectedVMDrives fails when any drive attached to VM vmID is
// credential protected.
func (s *VMService) refuseProtectedVMDrives(ctx context.Context, vmID, op string) error {
	if s.driveStore == nil {
		return nil
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vmID)
	if err != nil {
		return fmt.Errorf("list drives of VM %s: %w", vmID, err)
	}
	for _, d := range drives {
		if err := refuseProtected(d, op); err != nil {
			return err
		}
	}
	return nil
}

// checkCustodyAttach checks that VM vmID may mount protected drive d with
// readOnly. Only the bound VM (or, before the first attachment, any one VM)
// may, read-only, and never beside another VM.
func checkCustodyAttach(d *domain.Drive, vmID string, readOnly bool) error {
	if !d.CredentialProtected {
		return nil
	}
	if !readOnly {
		return fmt.Errorf("attach drive %q read-write: %w", d.Name, ErrCredentialProtected)
	}
	if d.CredentialVMID != "" && d.CredentialVMID != vmID {
		return fmt.Errorf("attach drive %q to VM %s: it is bound to VM %s; a replacement VM needs a new drive and enrollment: %w",
			d.Name, vmID, d.CredentialVMID, ErrCredentialProtected)
	}
	for _, a := range d.Attachments {
		if a.VMID != vmID {
			return fmt.Errorf("attach drive %q to a second VM: %w", d.Name, ErrCredentialProtected)
		}
	}
	return nil
}

// checkCustodyStart checks that VM vmID may run with its attached drives:
// every protected one is attached read-only, to it alone, and bound to it.
func (s *VMService) checkCustodyStart(ctx context.Context, vmID string) error {
	if s.driveStore == nil {
		return nil
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vmID)
	if err != nil {
		return fmt.Errorf("list drives of VM %s: %w", vmID, err)
	}
	for _, d := range drives {
		if !d.CredentialProtected {
			continue
		}
		a, _ := d.Attachment(vmID)
		if len(d.Attachments) != 1 || !a.ReadOnly || (d.CredentialVMID != "" && d.CredentialVMID != vmID) {
			return fmt.Errorf("start VM %s with drive %q: %w", vmID, d.Name, ErrCredentialProtected)
		}
	}
	return nil
}

// checkCustodyEligible checks that d may become protected: on this node's
// hot tier, attached to at most one VM and only read-only, without
// snapshots or a schedule naming it.
func (s *VMService) checkCustodyEligible(ctx context.Context, d *domain.Drive) error {
	if err := requireHot(d); err != nil {
		return err
	}
	switch len(d.Attachments) {
	case 0:
	case 1:
		if !d.Attachments[0].ReadOnly {
			return fmt.Errorf("drive %q is attached read-write; attach it read-only first: %w", d.Name, domain.ErrInvalidState)
		}
	default:
		return fmt.Errorf("drive %q is attached to %d VMs: %w", d.Name, len(d.Attachments), domain.ErrInvalidState)
	}
	if len(d.Attachments) == 1 {
		vm, err := s.store.Get(ctx, d.Attachments[0].VMID)
		if err != nil {
			return err
		}
		if vm.Draining() {
			return fmt.Errorf("VM %s of drive %q is moving: %w", vm.Name, d.Name, domain.ErrInvalidState)
		}
	}
	if s.driveSnapshots != nil {
		n, err := s.driveSnapshots.CountDriveSnapshots(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("count snapshots of drive %q: %w", d.Name, err)
		}
		if n > 0 {
			return fmt.Errorf("drive %q has %d snapshots; delete them first: %w", d.Name, n, domain.ErrInvalidState)
		}
	}
	if s.driveSchedules != nil {
		scheds, err := s.enabledSchedules(ctx, d)
		if err != nil {
			return fmt.Errorf("read snapshot schedules: %w: %w", err, domain.ErrUnavailable)
		}
		for _, sc := range scheds {
			if sc.DriveID == d.ID {
				return fmt.Errorf("snapshot schedule %s names drive %q; delete it first: %w", sc.Name, d.Name, domain.ErrInvalidState)
			}
		}
	}
	return nil
}

// custodyHold is the set of locks that keep a drive's custody state fixed.
type custodyHold struct {
	drive  *domain.Drive
	unlock func()
}

// holdCustody resolves driveRef and takes, in order, the lock of the VM it is
// attached to (if exactly one), its custody lock and its tier lock. The drive
// is read again under the locks.
func (s *VMService) holdCustody(ctx context.Context, d *domain.Drive) (*custodyHold, error) {
	var unlocks []func()
	release := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	if len(d.Attachments) == 1 {
		u, err := s.lockVM(ctx, d.Attachments[0].VMID)
		if err != nil {
			return nil, err
		}
		unlocks = append(unlocks, u)
	}
	unlocks = append(unlocks, s.lockCustody(d.ID))
	u, err := s.lockDriveTier(ctx, d.ID)
	if err != nil {
		release()
		return nil, err
	}
	unlocks = append(unlocks, u)
	cur, err := s.driveStore.GetDrive(ctx, d.ID)
	if err != nil {
		release()
		return nil, err
	}
	// The attachment changed before the VM lock was taken: start again.
	if len(cur.Attachments) != len(d.Attachments) ||
		(len(cur.Attachments) == 1 && cur.Attachments[0].VMID != d.Attachments[0].VMID) {
		release()
		return nil, fmt.Errorf("drive %q attachments changed; try again: %w", d.Name, domain.ErrConflict)
	}
	return &custodyHold{drive: cur, unlock: release}, nil
}

// protectDriveLocked marks d protected durably, binding it to the VM it is
// attached to, if any. The caller holds d's custody hold.
func (s *VMService) protectDriveLocked(ctx context.Context, d *domain.Drive) error {
	if d.CredentialProtected {
		return nil
	}
	if err := s.checkCustodyEligible(ctx, d); err != nil {
		return err
	}
	vmID := ""
	if len(d.Attachments) == 1 {
		vmID = d.Attachments[0].VMID
	}
	if err := s.driveStore.UpdateDriveCredentialCustody(ctx, d.ID, true, vmID); err != nil {
		return fmt.Errorf("mark drive %q protected: %w: %w", d.Name, err, domain.ErrUnavailable)
	}
	d.CredentialProtected, d.CredentialVMID = true, vmID
	s.syncDrive(ctx, s.reloadDrive(ctx, d))
	log.Info("drive marked credential protected", "drive", d.Name, "vm", vmID, "principal", principalName(ctx))
	return nil
}

// ProtectDriveCredential marks an existing drive as credential protected, for
// a drive that holds a secret but predates drive credentials. A running VM
// that has it attached read-only keeps it; a drive that can't be protected
// (shared, read-write, moving, cold, snapshotted) is refused unchanged.
func (s *VMService) ProtectDriveCredential(ctx context.Context, driveRef string) (*domain.Drive, error) {
	d, _, err := s.credentialDrive(ctx, driveRef, driveChangeCaps)
	if err != nil {
		return nil, err
	}
	h, err := s.holdCustody(ctx, d)
	if err != nil {
		return nil, err
	}
	defer h.unlock()
	if err := s.protectDriveLocked(ctx, h.drive); err != nil {
		return nil, err
	}
	return h.drive, nil
}
