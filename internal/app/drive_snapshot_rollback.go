// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// preRollbackMinExpiry is the shortest time a pre-rollback snapshot is kept
// (rule 8 of docs/drive-snapshots-design.md).
const preRollbackMinExpiry = 7 * 24 * time.Hour

// rollbackLockTries bounds how often RollbackDriveSnapshot starts over when
// the drive is attached to another VM while it waits for the VMs' locks.
const rollbackLockTries = 3

// driveScheduleMaxAge returns the longest max_age of the enabled snapshot
// schedules that match drive d, or 0 when none matches or the schedules
// can't be read (the 7-day minimum still applies then).
func (s *VMService) driveScheduleMaxAge(ctx context.Context, d *domain.Drive) time.Duration {
	scheds, err := s.enabledSchedules(ctx, d)
	if err != nil {
		log.Warn("pre-rollback expiry: read snapshot schedules", "drive", d.Name, "err", err)
		return 0
	}
	var longest time.Duration
	for _, sc := range scheds {
		longest = max(longest, sc.MaxAge)
	}
	return longest
}

// preRollbackExpiry is when a pre-rollback snapshot of d taken at now
// expires: after max(7 days, the longest max_age of d's schedules).
func (s *VMService) preRollbackExpiry(ctx context.Context, d *domain.Drive, now time.Time) time.Time {
	return now.Add(max(preRollbackMinExpiry, s.driveScheduleMaxAge(ctx, d)))
}

// RollbackDriveSnapshot replaces a drive's data with that of one of its
// snapshots. It needs drive:create on the drive and vm:launch on every VM
// the drive is attached to, all of which must be stopped; they stay locked
// for the duration. A cold drive is staged back first and stays hot. A
// pre-rollback snapshot of the current data is taken before anything
// changes, so the rollback loses nothing. Newer snapshots stay. It returns
// the drive and the pre-rollback snapshot.
func (s *VMService) RollbackDriveSnapshot(ctx context.Context, id string) (*domain.Drive, *domain.DriveSnapshot, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, nil, err
	}
	snap, err := s.getLiveSnapshot(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkLocalNode("drive snapshot "+snap.ID, snap.NodeID); err != nil {
		return nil, nil, err
	}
	d, err := s.driveStore.GetDrive(ctx, snap.DriveID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, fmt.Errorf("drive %q of snapshot %s was deleted; restore the snapshot as a new drive instead: %w",
			snap.DriveName, snap.ID, domain.ErrInvalidState)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := s.authorizeRollback(ctx, d); err != nil {
		return nil, nil, err
	}
	if err := s.checkLocalNode("drive "+d.Name, d.NodeID); err != nil {
		return nil, nil, err
	}

	d, release, err := s.lockRollbackDrive(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	// The locks were taken after the first check: check again with what is
	// attached now.
	if err := s.authorizeRollback(ctx, d); err != nil {
		return nil, nil, err
	}
	if err := s.checkRollbackVMsStopped(ctx, d); err != nil {
		return nil, nil, err
	}
	// The snapshot may have been deleted while this waited.
	if snap, err = s.getLiveSnapshot(ctx, snap.ID); err != nil {
		return nil, nil, err
	}

	now := s.snapshotNow()
	name, err := s.preRollbackName(ctx, d, now)
	if err != nil {
		return nil, nil, err
	}
	expires := s.preRollbackExpiry(ctx, d, now)
	pre, err := s.takeDriveSnapshot(ctx, d, name, domain.DriveSnapshotPreRollback, "", &expires)
	if err != nil {
		return nil, nil, fmt.Errorf("take the pre-rollback snapshot of drive %q: %w", d.Name, err)
	}
	if err := s.storage.RollbackFromDriveSnapshot(ctx, d.ID, snap.ID, d.Name); err != nil {
		return nil, nil, fmt.Errorf("roll drive %q back to snapshot %s (its data before is in snapshot %s): %w",
			d.Name, snap.ID, pre.ID, err)
	}
	// The new volume has no limit yet. The rollback itself is done, so a
	// failure here is reported but leaves the data rolled back.
	if err := s.storage.SetVolumeQuota(ctx, d.Name, d.SizeBytes); err != nil {
		return nil, nil, fmt.Errorf("limit rolled back drive %q (the rollback to snapshot %s is done): %w", d.Name, snap.ID, err)
	}
	// The new volume is outside the drive's snapshot group, which bounds
	// the drive and its snapshots together (rule 10): put it back in.
	if err := s.joinSnapshotGroup(ctx, d); err != nil {
		return nil, nil, fmt.Errorf("snapshot space of rolled back drive %q (the rollback to snapshot %s is done): %w", d.Name, snap.ID, err)
	}
	s.syncDrive(ctx, d)
	log.Info("drive rolled back", "drive", d.Name, "drive_id", d.ID, "snapshot", snap.ID, "snapshot_name", snap.Name,
		"pre_rollback_snapshot", pre.ID, "principal", principalName(ctx))
	return d, pre, nil
}

// authorizeRollback checks drive:create on d and vm:launch on every VM d is
// attached to (rule 4).
func (s *VMService) authorizeRollback(ctx context.Context, d *domain.Drive) error {
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return err
	}
	p, pe := s.CallerPolicy(ctx)
	if !pe.Bound() {
		return nil
	}
	for _, id := range attachedVMIDs(d) {
		vm, err := s.store.Get(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("drive %q is attached to unknown VM %s: %w", d.Name, id, domain.ErrInvalidState)
		}
		if err != nil {
			return fmt.Errorf("get VM %s of drive %q: %w", id, d.Name, err)
		}
		// The request was admitted for drive:create, so vm:launch itself
		// is checked here, not only its scope.
		if !pe.VMLaunchAccess(p, vm.ID).Allows(vm.Owner, vm.Tags) {
			return fmt.Errorf("drive %q is attached to VM %s, which is outside the vm_scope of your vm:launch permission: %w",
				d.Name, vm.Name, domain.ErrForbidden)
		}
	}
	return nil
}

// lockRollbackDrive takes the locks of every VM d is attached to, in ID
// order, then keeps d hot (staging it back if it is cold), the same order
// as offloading takes them. It returns d as read under the locks. If d was
// attached to another VM meanwhile, it starts over.
func (s *VMService) lockRollbackDrive(ctx context.Context, d *domain.Drive) (*domain.Drive, func(), error) {
	for range rollbackLockTries {
		vmIDs := attachedVMIDs(d)
		var unlocks []func()
		release := func() {
			for i := len(unlocks) - 1; i >= 0; i-- {
				unlocks[i]()
			}
		}
		ok := true
		for _, vmID := range vmIDs {
			unlock, err := s.lockVM(ctx, vmID)
			if err != nil {
				release()
				return nil, nil, err
			}
			unlocks = append(unlocks, unlock)
		}
		hot, err := s.holdDriveHot(ctx, d)
		if err != nil {
			release()
			return nil, nil, err
		}
		unlocks = append(unlocks, hot)
		fresh, err := s.driveStore.GetDrive(ctx, d.ID)
		if err != nil {
			release()
			return nil, nil, err
		}
		for _, id := range attachedVMIDs(fresh) {
			if !slices.Contains(vmIDs, id) {
				ok = false
			}
		}
		if ok {
			return fresh, release, nil
		}
		release()
		d = fresh
	}
	return nil, nil, fmt.Errorf("drive %q kept being attached to other VMs; retry: %w", d.Name, domain.ErrInvalidState)
}

// attachedVMIDs returns the IDs of the VMs d is attached to, sorted.
func attachedVMIDs(d *domain.Drive) []string {
	ids := make([]string, 0, len(d.Attachments))
	for _, a := range d.Attachments {
		if !slices.Contains(ids, a.VMID) {
			ids = append(ids, a.VMID)
		}
	}
	slices.Sort(ids)
	return ids
}

// checkRollbackVMsStopped refuses unless every VM d is attached to is
// stopped. The caller holds their locks, so none can start meanwhile.
func (s *VMService) checkRollbackVMsStopped(ctx context.Context, d *domain.Drive) error {
	for _, id := range attachedVMIDs(d) {
		vm, err := s.store.Get(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("drive %q is attached to unknown VM %s: %w", d.Name, id, domain.ErrInvalidState)
		}
		if err != nil {
			return fmt.Errorf("get VM %s of drive %q: %w", id, d.Name, err)
		}
		// A paused VM is stored as running.
		if vm.State == domain.VMStateRunning {
			return fmt.Errorf("drive %q is attached to VM %s, which is %s; stop it before rolling the drive back: %w",
				d.Name, vm.Name, vm.State, domain.ErrInvalidState)
		}
	}
	return nil
}

// preRollbackName returns a free name for a pre-rollback snapshot of d:
// "rollback-<yymmdd-hhmmss UTC>", with "-2" to "-9" appended if rollbacks
// of the same second took the name already. ("pre-rollback-<stamp>" would
// be longer than names may be.)
func (s *VMService) preRollbackName(ctx context.Context, d *domain.Drive, now time.Time) (string, error) {
	existing, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{DriveID: d.ID})
	if err != nil {
		return "", fmt.Errorf("list drive snapshots: %w", err)
	}
	base := "rollback-" + now.Format(driveSnapshotTimeFormat)
	taken := func(name string) bool {
		return slices.ContainsFunc(existing, func(e *domain.DriveSnapshot) bool { return e.Name == name })
	}
	if !taken(base) {
		return base, nil
	}
	for i := 2; i <= 9; i++ {
		if name := base + "-" + strconv.Itoa(i); !taken(name) {
			return name, nil
		}
	}
	return "", fmt.Errorf("drive %q was rolled back too often this second; retry: %w", d.Name, domain.ErrInvalidState)
}
