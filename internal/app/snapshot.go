// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// quotaTimeout bounds applying a quota that must outlive the request.
const quotaTimeout = 30 * time.Second

// reapplyRootQuota limits a VM's rootfs again after its writable layer was
// replaced. The old one is already gone, so this runs even if the caller has
// given up.
func (s *VMService) reapplyRootQuota(ctx context.Context, vm *domain.VM) error {
	if vm.RootSize <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quotaTimeout)
	defer cancel()
	if err := s.runtime.SetSnapshotQuota(ctx, vm.ID+"-snap", vm.RootSize); err != nil {
		return fmt.Errorf("restore root size quota: %w", err)
	}
	return nil
}

// CreateSnapshot creates a point-in-time snapshot of the VM's rootfs and all
// attached drives. The VM must be stopped: snapshotting replaces the rootfs's
// writable layer, which a running VM would keep writing to.
func (s *VMService) CreateSnapshot(ctx context.Context, vmRef, name string) (*domain.Snapshot, error) {
	if s.snapshotStore == nil {
		return nil, fmt.Errorf("snapshots not configured: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(name); err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrValidation, err)
	}

	vm, err := s.resolveFor(ctx, vmRef, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// Snapshots copy every attached drive.
	if err := s.authorizeVMDrives(ctx, vm.ID, driveVMCaps...); err != nil {
		return nil, err
	}
	// Nothing may start the VM while its rootfs is snapshotted; a pending
	// restart waits.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("stop VM before snapshot: %w", domain.ErrInvalidState)
	}

	// Look up drives before touching the rootfs, so a failure here changes
	// nothing.
	var drives []*domain.Drive
	if s.driveStore != nil && s.storage != nil {
		if drives, err = s.driveStore.GetDrivesByVM(ctx, vm.ID); err != nil {
			return nil, fmt.Errorf("get drives: %w", err)
		}
	}
	// Cold drives are staged back first, so they can be snapshotted.
	releaseDrives, err := s.holdDrivesHot(ctx, drives)
	if err != nil {
		return nil, err
	}
	defer releaseDrives()

	snap := &domain.Snapshot{
		ID:        nxid.New(),
		VMID:      vm.ID,
		Name:      name,
		CreatedAt: time.Now().UTC(),
	}

	// Snapshot rootfs.
	rootfsSnapName := vm.ID + "@" + name
	if err := s.runtime.SnapshotRootfs(ctx, vm.ID, rootfsSnapName); err != nil {
		return nil, fmt.Errorf("snapshot rootfs: %w", err)
	}
	// Snapshotting replaced the writable layer. A failure here is reported once
	// the snapshot is complete: the committed rootfs can't be removed while the
	// new layer is based on it, so abandoning it would only strand its name.
	quotaErr := s.reapplyRootQuota(ctx, vm)

	// Snapshot attached drives.
	for _, d := range drives {
		driveSnapName := d.Name + "@" + name
		if err := s.storage.SnapshotVolume(ctx, d.Name, driveSnapName); err != nil {
			s.runtime.DeleteRootfsSnapshot(ctx, rootfsSnapName) //nolint:errcheck
			s.cleanupDriveSnapshots(ctx, drives, name)
			return nil, fmt.Errorf("snapshot drive %s: %w", d.Name, err)
		}
	}

	// Persist metadata.
	if err := s.snapshotStore.CreateSnapshot(ctx, snap); err != nil {
		s.runtime.DeleteRootfsSnapshot(ctx, rootfsSnapName) //nolint:errcheck
		s.cleanupAllSnapshots(ctx, vm.ID, name)
		return nil, fmt.Errorf("persist snapshot: %w", err)
	}

	if quotaErr != nil {
		return nil, fmt.Errorf("snapshot %q was created, but: %w", name, quotaErr)
	}
	return snap, nil
}

// ListSnapshots returns all snapshots for a VM.
func (s *VMService) ListSnapshots(ctx context.Context, vmRef string) ([]*domain.Snapshot, error) {
	if s.snapshotStore == nil {
		return nil, fmt.Errorf("snapshots not configured: %w", domain.ErrValidation)
	}
	vm, err := s.store.Resolve(ctx, vmRef)
	if err != nil {
		return nil, err
	}
	return s.snapshotStore.ListSnapshots(ctx, vm.ID)
}

// DeleteSnapshot removes a snapshot and its on-disk data.
func (s *VMService) DeleteSnapshot(ctx context.Context, vmRef, snapRef string) error {
	if s.snapshotStore == nil {
		return fmt.Errorf("snapshots not configured: %w", domain.ErrValidation)
	}
	vm, err := s.resolveToChange(ctx, vmRef, capVMDelete)
	if err != nil {
		return err
	}
	snap, err := s.resolveSnapshot(ctx, vm.ID, snapRef)
	if err != nil {
		return err
	}

	// Delete rootfs snapshot.
	rootfsSnapName := vm.ID + "@" + snap.Name
	if err := s.deleteRootfsSnapshot(ctx, rootfsSnapName); err != nil {
		return err
	}

	// Delete drive snapshots.
	s.cleanupAllSnapshots(ctx, vm.ID, snap.Name)

	// Delete metadata.
	return s.snapshotStore.DeleteSnapshot(ctx, snap.ID)
}

// deleteRootfsSnapshot removes a committed rootfs snapshot. A snapshot that
// later snapshots, the VM's writable layer or a clone still build on can't be
// removed yet; containerd keeps it until they are gone (DeleteVM reclaims the
// VM's own chain), so that is not an error.
func (s *VMService) deleteRootfsSnapshot(ctx context.Context, name string) error {
	err := s.runtime.DeleteRootfsSnapshot(ctx, name)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, domain.ErrSnapshotInUse):
		log.Info("rootfs snapshot still has children; keeping its backing layer until they are removed",
			"snapshot", name)
		return nil
	default:
		return fmt.Errorf("delete rootfs snapshot: %w", err)
	}
}

// RestoreSnapshot rolls back a stopped VM to a previous snapshot.
func (s *VMService) RestoreSnapshot(ctx context.Context, vmRef, snapRef string) error {
	if s.snapshotStore == nil {
		return fmt.Errorf("snapshots not configured: %w", domain.ErrValidation)
	}
	vm, err := s.resolveToChange(ctx, vmRef, capVMLaunch)
	if err != nil {
		return err
	}
	// Restoring rolls back every attached drive.
	if err := s.authorizeVMDrives(ctx, vm.ID, driveVMCaps...); err != nil {
		return err
	}
	// Nothing may start the VM while its rootfs and drives are rolled back; a
	// pending restart waits.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return err
	}
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("stop VM before restore: %w", domain.ErrInvalidState)
	}
	snap, err := s.resolveSnapshot(ctx, vm.ID, snapRef)
	if err != nil {
		return err
	}

	// Restore rootfs.
	rootfsSnapName := vm.ID + "@" + snap.Name
	if err := s.runtime.RestoreRootfs(ctx, rootfsSnapName, vm.ID); err != nil {
		return fmt.Errorf("restore rootfs: %w", err)
	}
	if err := s.reapplyRootQuota(ctx, vm); err != nil {
		return err
	}

	// Restore drives.
	if s.driveStore != nil && s.storage != nil {
		drives, err := s.driveStore.GetDrivesByVM(ctx, vm.ID)
		if err != nil {
			return fmt.Errorf("get drives: %w", err)
		}
		// Restoring replaces the hot volume, so cold drives come back first.
		releaseDrives, err := s.holdDrivesHot(ctx, drives)
		if err != nil {
			return err
		}
		defer releaseDrives()
		for _, d := range drives {
			driveSnapName := d.Name + "@" + snap.Name
			if err := s.storage.RestoreVolume(ctx, driveSnapName, d.Name); err != nil {
				return fmt.Errorf("restore drive %s: %w", d.Name, err)
			}
			// The old volume is already gone, so there is nothing to roll back
			// to, and a caller giving up must not leave the new one unlimited.
			quotaCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quotaTimeout)
			err := s.storage.SetVolumeQuota(quotaCtx, d.Name, d.SizeBytes)
			cancel()
			if err != nil {
				return fmt.Errorf("limit restored drive %s: %w", d.Name, err)
			}
		}
	}

	return nil
}

// CloneSnapshot creates a new VM from a snapshot with new identity and network.
func (s *VMService) CloneSnapshot(ctx context.Context, vmRef, snapRef, newName string) (*domain.VM, error) {
	if s.snapshotStore == nil {
		return nil, fmt.Errorf("snapshots not configured: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(newName); err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrValidation, err)
	}

	vm, err := s.resolveFor(ctx, vmRef, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// The clone copies every attached drive.
	if err := s.authorizeVMDrives(ctx, vm.ID, driveVMCaps...); err != nil {
		return nil, err
	}
	snap, err := s.resolveSnapshot(ctx, vm.ID, snapRef)
	if err != nil {
		return nil, err
	}

	principal, remote, pe := s.policyCaller(ctx)
	owner := strings.TrimSpace(vm.Owner)
	if remote {
		owner = principal.Subject
	}
	// The clone carries none of the source's tags.
	if err := s.authorizeNewVM(ctx, owner, nil); err != nil {
		return nil, err
	}
	if err := s.authorizePrivileged(ctx, owner, nil, vm.Runtime, vm.Init, vm.NestedContainers); err != nil {
		return nil, err
	}
	// The clone keeps the source's health check: one that runs a command
	// needs vm:exec on the clone, as on create.
	if err := s.authorizeHealthCommand(ctx, newName, owner, nil, vm.HealthCheck); err != nil {
		return nil, err
	}
	// As on create: the clone runs the source's image, which must be inside the
	// caller's image_scope when it comes from a private registry.
	if err := s.mayRunImage(principal, remote, pe, vm.Image); err != nil {
		return nil, err
	}
	// The clone is a new VM on this node: a cordoned, draining or tainted
	// node refuses it (it has no tags, so it tolerates nothing).
	if err := s.checkNodeAdmits(nil); err != nil {
		return nil, err
	}

	// Check name conflict.
	if _, err := s.store.GetByName(ctx, newName); err == nil {
		return nil, fmt.Errorf("VM name %q: %w", newName, domain.ErrAlreadyExists)
	}

	rootfsSnapName := vm.ID + "@" + snap.Name
	if err := s.runtime.CheckCloneRootfs(ctx, rootfsSnapName); err != nil {
		return nil, fmt.Errorf("clone rootfs: %w", err)
	}

	// The clone claims the source's device classes, on its own owner's grant
	// (it carries no tags, so it is never persistent).
	if len(vm.DeviceClasses) > 0 {
		if err := validateVMHardware(vm.Runtime, vm.MemoryMiB, vm.DeviceClasses, nil); err != nil {
			return nil, err
		}
		if err := s.checkHardwarePolicy(ctx, pe, hardwareCheck{owner: owner, classes: vm.DeviceClasses}); err != nil {
			return nil, err
		}
	}
	cloneDevices, err := s.resolveVMDeviceClasses(ctx, &domain.VM{Name: newName, DeviceClasses: vm.DeviceClasses})
	if err != nil {
		return nil, err
	}

	// Check quotas before anything is created.
	var srcDrives []*domain.Drive
	var driveBytes int64
	if s.driveStore != nil && s.storage != nil {
		if srcDrives, err = s.driveStore.GetDrivesByVM(ctx, vm.ID); err != nil {
			return nil, fmt.Errorf("get source drives: %w", err)
		}
		for _, d := range srcDrives {
			driveBytes += int64(d.SizeBytes)
		}
	}
	quota, limits, err := s.reserveVM(ctx, pe, principal, owner,
		domain.CreateVMParams{Cores: vm.Cores, MemoryMiB: vm.MemoryMiB, RootSize: vm.RootSize, AllowRoot: vm.AllowRoot}, driveBytes)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	newID := nxid.New()

	// Network setup for new VM.
	netInfo, err := s.network.Setup(ctx, newID)
	if err != nil {
		return nil, fmt.Errorf("setup network: %w", err)
	}

	// discard removes the new container and its network after a failure, which
	// may be the caller giving up.
	discard := func() {
		ctx := context.WithoutCancel(ctx)
		s.runtime.Delete(ctx, newID)   //nolint:errcheck // best-effort rollback
		s.network.Teardown(ctx, newID) //nolint:errcheck // best-effort rollback
	}

	// Create containerd container (pulls image, gets fresh snapshot layer).
	// The clone gets its own ID, never the source's; Start rebuilds the env
	// with the clone's stored env on top.
	createOpts := []domain.CreateOpt{domain.WithEnv([]string{domain.VMIDEnvKey + "=" + newID})}
	if netInfo.NetNSPath != "" {
		createOpts = append(createOpts, domain.WithNetNS(netInfo.NetNSPath))
	}
	if vm.NestedContainers {
		createOpts = append(createOpts, domain.WithNestedContainers())
	}
	if vm.MemoryMiB > 0 {
		createOpts = append(createOpts, domain.WithMemoryLimit(domain.MemoryBytes(vm.MemoryMiB)))
	}
	if vm.Cores > 0 {
		createOpts = append(createOpts, domain.WithCPULimit(int64(vm.Cores)*100000, 100000, 0))
	}
	createOpts = append(createOpts, s.containerUserOpts(vm.ContainerUser(), &domain.VM{Name: newName, Owner: owner}, rootPolicyDenied(pe, vm.AllowRoot, limits))...)
	if len(cloneDevices) > 0 {
		createOpts = append(createOpts, domain.WithDevices(cloneDevices))
	}
	if err := s.runtime.Create(ctx, newID, vm.Image, vm.Runtime, createOpts...); err != nil {
		s.network.Teardown(context.WithoutCancel(ctx), newID) //nolint:errcheck // best-effort rollback
		return nil, fmt.Errorf("create container: %w", err)
	}

	// Replace rootfs with snapshot data.
	if err := s.runtime.RestoreRootfs(ctx, rootfsSnapName, newID); err != nil {
		discard()
		return nil, fmt.Errorf("restore rootfs for clone: %w", err)
	}

	// The restored snapshot replaces the one that carried the root size quota.
	if vm.RootSize > 0 {
		if err := s.runtime.SetSnapshotQuota(ctx, newID+"-snap", vm.RootSize); err != nil {
			discard()
			return nil, fmt.Errorf("set root size quota: %w", err)
		}
	}

	// Clone drive volumes. Their records need the VM record first.
	var clonedDrives []*domain.Drive
	removeVolumes := func() {
		for _, cd := range clonedDrives {
			s.storage.DeleteVolume(context.WithoutCancel(ctx), cd.Name) //nolint:errcheck // best-effort rollback
		}
	}
	for _, d := range srcDrives {
		newDriveName := newName + "-" + d.Name
		// CloneVolume, not RestoreVolume: the volume is new, and an existing
		// one of that name must not be replaced.
		if err := s.storage.CloneVolume(ctx, d.Name+"@"+snap.Name, newDriveName); err != nil {
			removeVolumes()
			discard()
			return nil, fmt.Errorf("clone drive %s: %w", d.Name, err)
		}
		clonedDrives = append(clonedDrives, &domain.Drive{
			ID:          nxid.New(),
			NodeID:      s.nodeID(),
			Owner:       owner,
			Name:        newDriveName,
			SizeBytes:   d.SizeBytes,
			MountPath:   d.MountPath,
			Attachments: []domain.DriveAttachment{{VMID: newID, ReadOnly: d.ReadOnlyFor(vm.ID)}},
			CreatedAt:   time.Now().UTC(),
		})
		if err := s.storage.SetVolumeQuota(ctx, newDriveName, d.SizeBytes); err != nil {
			removeVolumes()
			discard()
			return nil, fmt.Errorf("limit cloned drive %s: %w", newDriveName, err)
		}
	}

	// Create VM record.
	newVM := &domain.VM{
		ID:               newID,
		NodeID:           s.nodeID(),
		Owner:            owner,
		Creator:          creatorOf(ctx),
		Name:             newName,
		Labels:           copyLabels(vm.Labels),
		ProjectID:        vm.ProjectID,
		Endpoints:        domain.CopyEndpoints(vm.Endpoints),
		User:             vm.User,
		AdditionalGIDs:   slices.Clone(vm.AdditionalGIDs),
		AllowRoot:        vm.AllowRoot,
		AllowRootReason:  vm.AllowRootReason,
		Image:            vm.Image,
		Runtime:          vm.Runtime,
		State:            domain.VMStateCreated,
		RootSize:         vm.RootSize,
		Cores:            vm.Cores,
		MemoryMiB:        vm.MemoryMiB,
		DeviceClasses:    slices.Clone(vm.DeviceClasses),
		Shell:            vm.Shell,
		RestartPolicy:    vm.RestartPolicy,
		RestartStrategy:  vm.RestartStrategy,
		StopGraceSec:     vm.StopGraceSec,
		RestartMaxTries:  vm.RestartMaxTries,
		HealthCheck:      vm.HealthCheck,
		Init:             vm.Init,
		NestedContainers: vm.NestedContainers,
		TemplateID:       vm.TemplateID,
		CreatedAt:        time.Now().UTC(),
	}
	if netInfo.IP != "" {
		newVM.IP = netInfo.IP
		newVM.Gateway = netInfo.Gateway
		newVM.NetNSPath = netInfo.NetNSPath
	}

	if pe.Bound() {
		newVM.IdleTimeoutSec, newVM.MaxDurationSec = clampTimeouts(limits, vm.IdleTimeoutSec, vm.MaxDurationSec)
		newVM.StoppedTTLSec = s.clampStoppedTTL(true, limits, vm.StoppedTTLSec, newVM.IdleTimeoutSec, newVM.MaxDurationSec)
	}

	// Persist the VM and its drives together with releasing the reservation.
	err = quota.commit(func() error {
		if err := s.store.Create(ctx, newVM); err != nil {
			return fmt.Errorf("persist cloned VM: %w", err)
		}
		for i, d := range clonedDrives {
			if err := s.driveStore.CreateDrive(ctx, d); err != nil {
				ctx := context.WithoutCancel(ctx)
				for _, written := range clonedDrives[:i] {
					s.driveStore.DeleteDrive(ctx, written.ID) //nolint:errcheck // best-effort rollback
				}
				s.store.Delete(ctx, newID) //nolint:errcheck // best-effort rollback
				return fmt.Errorf("persist cloned drive: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		removeVolumes()
		discard()
		return nil, err
	}
	for _, d := range clonedDrives {
		log.Info("drive created", "id", d.ID, "name", d.Name, "vm", newVM.Name, "owner", d.Owner,
			"source", "vm clone", "principal", principalName(ctx))
	}
	if err := s.holdNewVMOrUndo(ctx, newID); err != nil {
		return nil, err
	}

	// Recreate container with drives mounted.
	if len(clonedDrives) > 0 {
		if err := s.recreateContainer(ctx, newVM); err != nil {
			return newVM, fmt.Errorf("recreate container with drives: %w", err)
		}
	}

	// DNS record for clone.
	if newVM.IP != "" {
		s.dns.AddRecord(ctx, newVM.Name, newVM.IP) //nolint:errcheck
	}

	return newVM, nil
}

// resolveSnapshot finds a snapshot by ID or name within a VM.
func (s *VMService) resolveSnapshot(ctx context.Context, vmID, ref string) (*domain.Snapshot, error) {
	// Try by ID first.
	snap, err := s.snapshotStore.GetSnapshot(ctx, ref)
	if err == nil && snap.VMID == vmID {
		return snap, nil
	}
	// Try by name.
	snap, err = s.snapshotStore.GetSnapshotByName(ctx, vmID, ref)
	if err != nil {
		return nil, fmt.Errorf("snapshot %q: %w", ref, domain.ErrNotFound)
	}
	return snap, nil
}

// cleanupDriveSnapshots removes drive snapshots for drives that were already
// snapshotted. Used for rollback during CreateSnapshot.
func (s *VMService) cleanupDriveSnapshots(ctx context.Context, drives []*domain.Drive, snapName string) {
	if s.storage == nil {
		return
	}
	for _, d := range drives {
		driveSnapName := d.Name + "@" + snapName
		s.storage.DeleteVolumeSnapshot(ctx, driveSnapName) //nolint:errcheck
	}
}

// cleanupAllSnapshots removes all drive snapshots for a VM snapshot name.
func (s *VMService) cleanupAllSnapshots(ctx context.Context, vmID, snapName string) {
	if s.driveStore == nil || s.storage == nil {
		return
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vmID)
	if err != nil {
		return
	}
	s.cleanupDriveSnapshots(ctx, drives, snapName)
}
