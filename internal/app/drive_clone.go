// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// snapshotNameMax is the maximum allowed length of a generated
// intermediate snapshot name. Btrfs caps subvolume names at 255 bytes
// (BTRFS_SUBVOL_NAME_MAX) — pkg/btrfs.CreateSnapshot enforces this.
// We pick 240 to leave headroom for the "@clone-" prefix and a 26-byte
// nxid suffix without ever provoking ErrNameTooLong from the kernel.
const snapshotNameMax = 240

// CloneDriveParams is the CSI-shaped input for cloning a drive from a
// source volume reference. Maps 1:1 to a k8s PVC-from-VolumeSnapshot
// dataSource:
//
//	apiVersion: v1
//	kind: PersistentVolumeClaim
//	spec:
//	  dataSource:
//	    kind: VolumeSnapshot          // implicit; intermediate
//	    name: <SnapshotName>          // optional; auto-generated when empty
//	  resources:
//	    requests:
//	      storage: <inherited from source>
//
// SourceVolumeRef is the existing drive name or ID to clone from.
// Name is the new drive's name (must be unique; nxid.ValidateName).
// MountPath is OPTIONAL; if empty, the clone inherits the source's
// MountPath. CSI separates volume creation from mount-target
// declaration — Nexus stores MountPath per drive only because the
// attach step uses it.
// SnapshotName is the name of the intermediate VolumeSnapshot. If
// empty, an ephemeral snapshot is created and deleted after the clone.
// If non-empty, the snapshot is retained under that name (CSI
// semantics — caller owns its lifecycle).
type CloneDriveParams struct {
	SourceVolumeRef string
	Name            string
	MountPath       string // optional
	SnapshotName    string // optional
	// AllowLive permits cloning a source that is attached read-write to a
	// running VM. See CloneDrive for the consistency this gives.
	AllowLive bool // optional
	// Tags are the new drive's tags. The source's tags are not copied.
	Tags []string // optional
	// AllowFullCopy permits a full copy (btrfs send | receive) when the
	// source is in a snapshot group, where a copy-on-write clone would
	// leave the quota numbers inconsistent. Without it such a clone fails
	// with domain.ErrInvalidState before anything is copied.
	AllowFullCopy bool // optional
}

// CloneDrive creates a new drive that is a copy-on-write clone of an
// existing source drive. The new drive is always unattached and writable.
//
// The source may be detached, attached read-only, or attached to a stopped
// VM. A source attached read-write to a running VM is rejected with
// domain.ErrInvalidState unless params.AllowLive is set. A live clone is
// an atomic btrfs snapshot and is only crash-consistent: data the guest
// has not yet written out is missing, and files being written may be
// partial. For seed or secrets drives, attach them read-only, or keep a
// dedicated unattached "-seed" drive when the source must be quiescent.
//
// While this node is cordoned or draining the clone is refused with
// domain.ErrNodeUnschedulable before anything is copied; node taints do not
// refuse it.
//
// Implementation: SnapshotVolume(src, intermediate) ->
// CloneVolume(intermediate, new) -> [optional] DeleteVolumeSnapshot.
func (s *VMService) CloneDrive(ctx context.Context, params CloneDriveParams) (*domain.Drive, error) {
	if s.storage == nil || s.driveStore == nil {
		return nil, fmt.Errorf("drives not enabled: %w", domain.ErrValidation)
	}
	if params.SourceVolumeRef == "" {
		return nil, fmt.Errorf("source_volume_ref is required: %w", domain.ErrValidation)
	}
	if params.Name == "" {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(params.Name); err != nil {
		return nil, fmt.Errorf("invalid name: %v: %w", err, domain.ErrValidation)
	}

	src, err := s.driveStore.ResolveDrive(ctx, params.SourceVolumeRef)
	if err != nil {
		return nil, err // store wraps with ErrNotFound
	}
	if err := s.authorizeDrive(ctx, src, driveChangeCaps...); err != nil {
		return nil, err
	}
	// A cordoned or draining node takes no new drives: refuse before any
	// snapshot, clone or quota charge so the caller fails over cheaply.
	if err := s.checkNodeAcceptsNewDrives(); err != nil {
		return nil, err
	}
	unlockCustody := s.lockCustody(src.ID)
	defer unlockCustody()
	if src, err = s.driveStore.GetDrive(ctx, src.ID); err != nil {
		return nil, err
	}
	if err := refuseProtected(src, "clone"); err != nil {
		return nil, err
	}
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, src.ID, true); err != nil {
		return nil, err
	}
	tags, err := validateDriveTags(params.Tags)
	if err != nil {
		return nil, err
	}
	// Cloning reads the data of every VM the drive is attached to.
	for _, a := range src.Attachments {
		if err := s.authorizeAttached(ctx, a.VMID, capDriveCreate); err != nil {
			return nil, err
		}
	}
	if err := s.checkCloneSource(ctx, src, params.AllowLive); err != nil {
		return nil, err
	}

	if existing, err := s.driveStore.GetDriveByName(ctx, params.Name); err == nil && existing != nil {
		return nil, fmt.Errorf("drive name %q: %w", params.Name, domain.ErrAlreadyExists)
	}

	owner := src.Owner
	principal, hasPrincipal := domain.PrincipalFromContext(ctx)
	isNonLoopback := hasPrincipal && !(principal.AuthMethod == "loopback" && principal.Subject == "loopback")
	if isNonLoopback && principal.Subject != "" {
		owner = principal.Subject
	}
	var admit func() error
	if pe := s.currentPolicy(); pe.Bound() && isNonLoopback {
		admit = func() error { return s.enforceDrivePolicyQuotas(ctx, pe, principal, src.SizeBytes) }
	}
	if err := s.authorizeNewDrive(ctx, owner, tags); err != nil {
		return nil, err
	}
	quota, err := s.reserveQuota(owner, quotaUsage{storage: int64(src.SizeBytes)}, admit)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	mountPath := params.MountPath
	if mountPath == "" {
		mountPath = src.MountPath
	}
	if err := domain.CheckNotSecretsPath("mount_path", mountPath); err != nil {
		return nil, err
	}

	snapName := params.SnapshotName
	retainSnapshot := snapName != ""
	if !retainSnapshot {
		snapName = generateEphemeralSnapName(src.Name)
	} else if domain.IsEphemeralCloneSnapshotName(snapName) {
		// The startup sweep removes snapshots of this form.
		return nil, fmt.Errorf("snapshot name %q is reserved for intermediate clone snapshots: %w",
			snapName, domain.ErrValidation)
	}

	// The clone is made and limited under a hidden staging name and only
	// renamed to params.Name once it is complete, so a clone that fails
	// (even one whose cleanup fails too, or a crash) never leaves a volume
	// under params.Name that would make every retry fail. Leftover staging
	// volumes are removed at startup (SweepCloneArtifacts).
	renamer, staged := s.storage.(domain.VolumeRenamer)
	target := params.Name
	if staged {
		target = cloneStagingName()
	}

	// Hold the writer VM's lock while checking it and taking the snapshot, so
	// it can't start halfway; a pending restart waits.
	src, unlockWriter, err := s.lockCloneSource(ctx, src, params.AllowLive)
	if err != nil {
		return nil, err
	}
	// A cold source is staged back first; it stays hot while snapshotted.
	releaseSrc, err := s.holdDriveHot(ctx, src)
	if err != nil {
		unlockWriter()
		return nil, err
	}
	fullCopy, err := s.cloneNeedsFullCopy(ctx, src, params.AllowFullCopy)
	if err != nil {
		releaseSrc()
		unlockWriter()
		return nil, err
	}
	cleanupCtx := context.WithoutCancel(ctx)
	if fullCopy {
		err = s.fullCopyClone(ctx, src, target, snapName, retainSnapshot)
		releaseSrc()
		unlockWriter()
		if err != nil {
			return nil, err
		}
	} else {
		err = s.storage.SnapshotVolume(ctx, src.Name, snapName)
		releaseSrc()
		unlockWriter()
		if err != nil {
			return nil, fmt.Errorf("snapshot source %s: %w", src.Name, err)
		}
		if err := s.storage.CloneVolume(ctx, snapName, target); err != nil {
			s.rollbackCloneSnapshot(cleanupCtx, snapName)
			return nil, fmt.Errorf("clone into %s: %w", params.Name, err)
		}
	}
	// A full copy without a retained snapshot pins its own, so there is
	// no intermediate snapshot to remove then.
	madeSnapshot := !fullCopy || retainSnapshot
	rollback := func(volume string) {
		s.rollbackCloneVolume(cleanupCtx, volume)
		if madeSnapshot {
			s.rollbackCloneSnapshot(cleanupCtx, snapName)
		}
	}

	if err := s.storage.SetVolumeQuota(ctx, target, src.SizeBytes); err != nil {
		rollback(target)
		return nil, fmt.Errorf("limit cloned drive %s: %w", params.Name, err)
	}
	if staged {
		if err := renamer.RenameVolume(ctx, target, params.Name); err != nil {
			rollback(target)
			if errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("publish cloned drive: a volume named %q already exists: %w: %w",
					params.Name, domain.ErrAlreadyExists, err)
			}
			return nil, fmt.Errorf("publish cloned drive %s: %w", params.Name, err)
		}
	}

	d := &domain.Drive{
		ID:        nxid.New(),
		NodeID:    s.nodeID(),
		Owner:     owner,
		Tags:      tags,
		Name:      params.Name,
		SizeBytes: src.SizeBytes,
		MountPath: mountPath,
		CreatedAt: time.Now().UTC(),
	}

	if err := quota.commit(func() error { return s.driveStore.CreateDrive(ctx, d) }); err != nil {
		volume := params.Name
		if staged {
			// Move it off params.Name first, so even a failed delete
			// leaves only a staging volume the startup sweep removes.
			aside := cloneStagingName()
			if rerr := renamer.RenameVolume(cleanupCtx, params.Name, aside); rerr != nil {
				log.Error("clone rollback: move unrecorded clone off its name",
					"volume", params.Name, "staging", aside, "err", rerr)
			} else {
				volume = aside
			}
		}
		rollback(volume)
		return nil, fmt.Errorf("persist cloned drive: %w", err)
	}

	if !retainSnapshot && !fullCopy {
		if err := s.storage.DeleteVolumeSnapshot(ctx, snapName); err != nil {
			// Non-fatal: the clone succeeded. The startup sweep
			// removes the leftover snapshot.
			log.Warn("clone: failed to delete intermediate snapshot",
				"snapshot", snapName, "err", err)
		}
	}

	log.Info("drive cloned",
		"id", d.ID, "name", d.Name, "source", src.Name,
		"snapshot_retained", retainSnapshot, "full_copy", fullCopy, "principal", principalName(ctx))
	return d, nil
}

// cloneStagingName returns a fresh, unique clone staging volume name.
func cloneStagingName() string { return domain.CloneStagingPrefix + nxid.New() }

// rollbackCloneVolume removes the volume of a failed clone, logging a
// failure: a staging volume left behind is removed by the startup sweep.
func (s *VMService) rollbackCloneVolume(ctx context.Context, name string) {
	if err := s.storage.DeleteVolume(ctx, name); err != nil {
		log.Error("clone rollback: delete volume", "volume", name, "err", err)
	}
}

// rollbackCloneSnapshot removes the intermediate snapshot of a failed
// clone, logging a failure.
func (s *VMService) rollbackCloneSnapshot(ctx context.Context, name string) {
	if err := s.storage.DeleteVolumeSnapshot(ctx, name); err != nil {
		log.Error("clone rollback: delete intermediate snapshot", "snapshot", name, "err", err)
	}
}

// SweepCloneArtifacts removes what failed or interrupted clones left
// behind (clone staging volumes and intermediate clone snapshots), when the
// storage backend supports it. It is best-effort: failures are logged and
// never stop the daemon. Call it at startup, before the API serves clones.
func (s *VMService) SweepCloneArtifacts(ctx context.Context) {
	sw, ok := s.storage.(domain.CloneArtifactSweeper)
	if !ok {
		return
	}
	n, err := sw.RemoveCloneArtifacts(ctx)
	if err != nil {
		log.Warn("clone sweep: some leftover clone artifacts could not be removed", "removed", n, "err", err)
		return
	}
	if n > 0 {
		log.Info("clone sweep: removed leftover clone artifacts", "count", n)
	}
}

// lockCloneSourceTries bounds how often lockCloneSource follows a writable
// attachment that moved to another VM while it waited for a lock.
const lockCloneSourceTries = 3

// lockCloneSource takes the lock of the VM that src is attached to
// read-write, reads src again and checks it with checkCloneSource. Call the
// returned function once the snapshot is taken. With allowLive set, or no
// writer, nothing is locked.
func (s *VMService) lockCloneSource(ctx context.Context, src *domain.Drive, allowLive bool) (*domain.Drive, func(), error) {
	noop := func() {}
	for range lockCloneSourceTries {
		w, ok := src.Writer()
		if !ok || allowLive {
			return src, noop, nil
		}
		unlock, err := s.lockVM(ctx, w.VMID)
		if err != nil {
			return nil, nil, err
		}
		fresh, err := s.driveStore.GetDrive(ctx, src.ID)
		if err != nil {
			unlock()
			return nil, nil, err
		}
		// Moving the writable attachment needs the writer's lock, so while
		// it is held the writer can't change.
		if nw, ok := fresh.Writer(); ok && nw.VMID != w.VMID {
			unlock()
			src = fresh
			continue
		}
		if err := s.checkCloneSource(ctx, fresh, false); err != nil {
			unlock()
			return nil, nil, err
		}
		return fresh, unlock, nil
	}
	return nil, nil, fmt.Errorf("source drive %q kept changing its writable attachment; retry: %w", src.Name, domain.ErrInvalidState)
}

// checkCloneSource reports whether src may be cloned given its attachments.
// Only a writable attachment matters: read-only VMs can't change the data.
func (s *VMService) checkCloneSource(ctx context.Context, src *domain.Drive, allowLive bool) error {
	w, ok := src.Writer()
	if !ok || allowLive {
		return nil
	}
	vm, err := s.store.Get(ctx, w.VMID)
	if errors.Is(err, domain.ErrNotFound) {
		// The attachment points at an unknown VM, so its state can't be checked.
		return fmt.Errorf("source drive %q is attached to unknown VM %s (set allow_live to clone it anyway): %w",
			src.Name, w.VMID, domain.ErrInvalidState)
	}
	if err != nil {
		return fmt.Errorf("get VM %s of source drive %q: %w", w.VMID, src.Name, err)
	}
	if vm.State != domain.VMStateRunning {
		return nil
	}
	return fmt.Errorf("source drive %q is attached read-write to running VM %s (set allow_live for a crash-consistent clone): %w",
		src.Name, w.VMID, domain.ErrInvalidState)
}

// generateEphemeralSnapName builds an intermediate snapshot name that
// stays inside btrfs's subvolume name cap. Format: "<src>@clone-<nxid>",
// truncating <src> from the right when the total would exceed
// snapshotNameMax. Truncation only affects internal naming — the
// generated name is opaque to callers.
func generateEphemeralSnapName(srcName string) string {
	suffix := "@clone-" + nxid.New()
	maxSrc := snapshotNameMax - len(suffix)
	if maxSrc < 1 {
		// nxid alone exceeds cap; should be unreachable but guard anyway.
		return strings.TrimPrefix(suffix, "@")
	}
	if len(srcName) > maxSrc {
		srcName = srcName[:maxSrc]
	}
	return srcName + suffix
}

// errGroupedCloneNeedsFullCopy refuses a copy-on-write clone of a drive in a
// snapshot group.
func errGroupedCloneNeedsFullCopy(name string) error {
	return fmt.Errorf("source drive %q has snapshots, so a copy-on-write clone would share data with its snapshot group; "+
		"set allow_full_copy to clone it as a full copy: %w", name, domain.ErrInvalidState)
}

// cloneNeedsFullCopy reports whether cloning src must be a full copy: it is
// in a snapshot group on a backend that keeps groups exact. Such a clone
// fails unless allowFullCopy is set.
func (s *VMService) cloneNeedsFullCopy(ctx context.Context, src *domain.Drive, allowFullCopy bool) (bool, error) {
	fc, ok := s.storage.(domain.VolumeFullCopier)
	if !ok {
		return false, nil
	}
	grouped, err := fc.VolumeInSnapshotGroup(ctx, src.Name)
	if err != nil {
		return false, fmt.Errorf("snapshot group of source drive %q: %w", src.Name, err)
	}
	if !grouped {
		return false, nil
	}
	if !allowFullCopy {
		return false, errGroupedCloneNeedsFullCopy(src.Name)
	}
	return true, nil
}

// fullCopyClone copies grouped drive src into the new volume name. A
// retained snapshot is taken first (it joins the source's group) and the
// copy is streamed from it, so the two hold the same data even for a live
// source; otherwise the copy pins its own snapshot.
func (s *VMService) fullCopyClone(ctx context.Context, src *domain.Drive, name, snapName string, retainSnapshot bool) error {
	fc := s.storage.(domain.VolumeFullCopier)
	if !retainSnapshot {
		if err := fc.FullCopyVolume(ctx, src.Name, name, src.SizeBytes, src.SizeBytes); err != nil {
			return fmt.Errorf("copy source %s into %s: %w", src.Name, name, err)
		}
		return nil
	}
	if err := s.storage.SnapshotVolume(ctx, src.Name, snapName); err != nil {
		return fmt.Errorf("snapshot source %s: %w", src.Name, err)
	}
	if err := fc.FullCopyVolumeSnapshot(ctx, snapName, name, src.SizeBytes, src.SizeBytes); err != nil {
		s.rollbackCloneSnapshot(context.WithoutCancel(ctx), snapName)
		return fmt.Errorf("copy snapshot %s of %s into %s: %w", snapName, src.Name, name, err)
	}
	return nil
}
