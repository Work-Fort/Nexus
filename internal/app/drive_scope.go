// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Capabilities whose vm_scope must cover a drive, by action. See
// docs/drive-access-design.md.
var (
	// driveReadCaps: reading a drive's record (get, list).
	driveReadCaps = []string{capDriveCreate, capVMLaunch, capVMExec}
	// driveChangeCaps: attach, detach, clone, delete, pin-hot, stage-hot.
	driveChangeCaps = []string{capDriveCreate}
	// driveVMCaps: actions on a VM that copy, roll back or move its drives
	// (export, snapshot, restore, clone-from-snapshot, migrate).
	driveVMCaps = []string{capDriveCreate, capVMLaunch}
)

// maxDriveTags bounds a drive's tags, as for VMs.
const maxDriveTags = 20

func (s *VMService) driveAccess(ctx context.Context, caps ...string) auth.DriveAccess {
	p, pe := s.CallerPolicy(ctx)
	return pe.DriveAccess(p, caps...)
}

func errDriveOutOfScope(d *domain.Drive, caps []string) error {
	if strings.TrimSpace(d.Owner) == "" {
		return fmt.Errorf("drive %q has no owner; an operator must assign one first (nexus drive set-owner %s <owner>): %w",
			d.Name, d.Name, domain.ErrForbidden)
	}
	return fmt.Errorf("drive %q is outside the vm_scope of your %s permission: %w",
		d.Name, strings.Join(caps, " or "), domain.ErrForbidden)
}

// authorizeDrive checks that a rule granting any of caps covers drive d by its
// owner and tags, whether or not it is attached.
func (s *VMService) authorizeDrive(ctx context.Context, d *domain.Drive, caps ...string) error {
	if !s.driveAccess(ctx, caps...).Allows(d.Owner, d.Tags) {
		return errDriveOutOfScope(d, caps)
	}
	return nil
}

// authorizeVMDrives checks authorizeDrive for every drive attached to VM vmID.
func (s *VMService) authorizeVMDrives(ctx context.Context, vmID string, caps ...string) error {
	if s.driveStore == nil {
		return nil
	}
	access := s.driveAccess(ctx, caps...)
	if access.Operator() {
		return nil
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vmID)
	if err != nil {
		return fmt.Errorf("get drives: %w", err)
	}
	for _, d := range drives {
		if !access.Allows(d.Owner, d.Tags) {
			return errDriveOutOfScope(d, caps)
		}
	}
	return nil
}

// authorizeNewDrive checks that the caller may create a drive with this owner
// and these tags.
func (s *VMService) authorizeNewDrive(ctx context.Context, owner string, tags []string) error {
	p, pe := s.CallerPolicy(ctx)
	if err := pe.CheckNewDrive(p, owner, tags); err != nil {
		return fmt.Errorf("%w: %w", err, domain.ErrForbidden)
	}
	return nil
}

// validateDriveTags checks tag names and count, and returns them without
// duplicates, in order.
func validateDriveTags(tags []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if err := nxid.ValidateName(tag); err != nil {
			return nil, fmt.Errorf("invalid tag %q: %v: %w", tag, err, domain.ErrValidation)
		}
		if !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	if len(out) > maxDriveTags {
		return nil, fmt.Errorf("too many tags (max %d): %w", maxDriveTags, domain.ErrValidation)
	}
	return out, nil
}

// SetDriveOwner assigns a drive's owner and replaces its tags. Only an
// operator may: a rule granting "*" or node:admin, the local host or a cluster
// peer. It is how unowned drives are handed to someone.
func (s *VMService) SetDriveOwner(ctx context.Context, ref, owner string, tags []string) (*domain.Drive, error) {
	if s.driveStore == nil {
		return nil, fmt.Errorf("drives not configured: %w", domain.ErrValidation)
	}
	p, pe := s.CallerPolicy(ctx)
	if !pe.IsDriveOperator(p) {
		return nil, fmt.Errorf("assigning a drive's owner needs \"*\" or node:admin: %w", domain.ErrForbidden)
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return nil, fmt.Errorf("owner is required: %w", domain.ErrValidation)
	}
	tags, err := validateDriveTags(tags)
	if err != nil {
		return nil, err
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, d.ID, false); err != nil {
		return nil, err
	}
	if err := s.driveStore.UpdateDriveOwner(ctx, d.ID, owner, tags); err != nil {
		return nil, fmt.Errorf("store drive owner: %w", err)
	}
	d = s.reloadDrive(ctx, d)
	d.Owner, d.Tags = owner, tags
	s.syncDrive(ctx, d)
	log.Info("drive owner assigned", "drive", d.Name, "owner", owner, "tags", tags, "principal", principalName(ctx))
	return d, nil
}
