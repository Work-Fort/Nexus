// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

// ResizeDrive changes a drive's size to size (such as "20G"), live: the drive
// may stay attached to running VMs. It moves the volume's quota limit and, when
// the drive has a snapshot group, the group's limit (its size plus its
// snapshot space), then records the new size, so everything that reads
// size_bytes (rollback, restore, clone, tiering, quotas) agrees with the limit.
//
// Growing needs room for the extra bytes in the owner's storage quota (and in
// its snapshot space, when that follows the drive's size and the drive has
// snapshots). Shrinking needs the volume's measured usage to fit the new size,
// and fails when the usage can't be measured. A cold drive can grow (it gets
// the new limit when it is staged back) but not shrink, since its usage isn't
// measured while it is cold. It needs drive:create for the drive.
func (s *VMService) ResizeDrive(ctx context.Context, ref, size string) (*domain.Drive, error) {
	if s.storage == nil || s.driveStore == nil {
		return nil, fmt.Errorf("drives not enabled: %w", domain.ErrValidation)
	}
	if strings.TrimSpace(size) == "" {
		return nil, fmt.Errorf("size is required: %w", domain.ErrValidation)
	}
	newSize, err := bytesize.Parse(size)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", err, domain.ErrValidation)
	}
	if newSize == 0 {
		return nil, fmt.Errorf("size must be greater than 0: %w", domain.ErrValidation)
	}
	if err := checkSize("size", newSize); err != nil {
		return nil, err
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, d.ID, false); err != nil {
		return nil, err
	}
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return nil, err
	}
	for _, a := range d.Attachments {
		if err := s.authorizeAttached(ctx, a.VMID, capDriveCreate); err != nil {
			return nil, err
		}
	}
	if err := s.checkLocalNode("drive "+d.Name, d.NodeID); err != nil {
		return nil, err
	}

	// The tier lock keeps tiering, snapshots and rollback from working on the
	// drive's volume while its limits move.
	unlock, err := s.lockDriveTier(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return nil, err
	}
	oldSize := d.SizeBytes
	if newSize == oldSize {
		s.AnnotateDriveSnapshots(ctx, d)
		return d, nil
	}

	hot := d.EffectiveTier() == domain.DriveTierHot
	switch {
	case !hot && d.EffectiveTier() != domain.DriveTierCold:
		return nil, fmt.Errorf("drive %q is moving between tiers (%s); try again when it is done: %w",
			d.Name, d.EffectiveTier(), domain.ErrInvalidState)
	case !hot && newSize < oldSize:
		return nil, fmt.Errorf("drive %q is on the cold tier, where its usage isn't measured; stage it hot to shrink it: %w",
			d.Name, domain.ErrInvalidState)
	case hot && newSize < oldSize:
		used, err := s.resizeVolumeUsage(ctx, d)
		if err != nil {
			return nil, fmt.Errorf("shrink drive %q: can't measure its usage, so it keeps its size: %w", d.Name, err)
		}
		if used > newSize {
			return nil, fmt.Errorf("shrink drive %q: it uses %d bytes, more than the requested %d: %w",
				d.Name, used, newSize, domain.ErrValidation)
		}
		if err := s.checkShrinkSnapshotGroup(ctx, d, newSize); err != nil {
			return nil, err
		}
	}

	// Quota: the growth of the drive's size and of its charged snapshot space.
	resized := *d
	resized.SizeBytes = newSize
	delta := int64(newSize) - int64(oldSize)
	if charged, err := s.snapshotSpaceCharged(ctx, d); err != nil {
		return nil, err
	} else if charged {
		delta += int64(s.driveSnapshotSpace(ctx, &resized)) - int64(s.driveSnapshotSpace(ctx, d))
	}
	var admit func() error
	if p, remote, pe := s.policyCaller(ctx); remote && pe.Bound() && delta > 0 {
		admit = func() error {
			if err := s.enforceStorageQuota(ctx, pe, p, d.Owner, delta); err != nil {
				return fmt.Errorf("growing drive %q adds %d bytes: %w", d.Name, delta, err)
			}
			return nil
		}
	}
	reserve := quotaUsage{storage: max(delta, 0)}
	quota, err := s.reserveQuota(strings.TrimSpace(d.Owner), reserve, admit)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	// Limits first: a stored size the limits don't match is what this
	// operation exists to prevent. A cold drive has no volume; staging it back
	// applies the stored size.
	cleanCtx := context.WithoutCancel(ctx)
	var undo []func()
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	if hot {
		if err := s.storage.SetVolumeQuota(ctx, d.Name, newSize); err != nil {
			return nil, fmt.Errorf("resize drive %q: %w", d.Name, err)
		}
		undo = append(undo, func() {
			if err := s.storage.SetVolumeQuota(cleanCtx, d.Name, oldSize); err != nil {
				log.Error("resize drive: restore volume quota", "drive", d.Name, "size", oldSize, "err", err)
			}
		})
		if sp, ok := s.snapshotSpaceStorage(); ok && d.SnapshotQgroup != "" {
			oldLimit, newLimit := s.snapshotGroupLimit(ctx, d), s.snapshotGroupLimit(ctx, &resized)
			if err := sp.LimitSnapshotGroup(ctx, d.SnapshotQgroup, newLimit); err != nil {
				rollback()
				return nil, fmt.Errorf("resize drive %q: limit its snapshot group: %w", d.Name, err)
			}
			undo = append(undo, func() {
				if err := sp.LimitSnapshotGroup(cleanCtx, d.SnapshotQgroup, oldLimit); err != nil {
					log.Error("resize drive: restore snapshot group limit", "drive", d.Name, "limit", oldLimit, "err", err)
				}
			})
		}
	}
	if err := quota.commit(func() error { return s.driveStore.UpdateDriveSize(ctx, d.ID, newSize) }); err != nil {
		rollback()
		return nil, fmt.Errorf("store drive size: %w", err)
	}
	d = s.reloadDrive(ctx, d)
	d.SizeBytes = newSize
	s.syncDrive(ctx, d)
	log.Info("drive resized", "drive", d.Name, "drive_id", d.ID, "from", oldSize, "to", newSize,
		"tier", d.EffectiveTier(), "attached", len(d.Attachments), "principal", principalName(ctx))
	s.AnnotateDriveSnapshots(ctx, d)
	return d, nil
}

// checkShrinkSnapshotGroup makes sure hot drive d's snapshot group, if it has
// one, already fits the limit it gets at size newSize, so a shrink never caps
// the group below what the drive and its snapshots hold (writes from a running
// VM would then fail with EDQUOT). A group whose usage can't be read keeps its
// drive's size.
func (s *VMService) checkShrinkSnapshotGroup(ctx context.Context, d *domain.Drive, newSize uint64) error {
	sp, ok := s.snapshotSpaceStorage()
	if !ok || d.SnapshotQgroup == "" {
		return nil
	}
	resized := *d
	resized.SizeBytes = newSize
	newLimit := s.snapshotGroupLimit(ctx, &resized)
	u, err := sp.SnapshotUsage(ctx, d.SnapshotQgroup)
	if err != nil {
		return fmt.Errorf("shrink drive %q: can't measure its snapshot group, so it keeps its size: %w: %w: %w",
			d.Name, errUsageUnmeasured, err, domain.ErrInvalidState)
	}
	if u.UsedBytes > newLimit {
		return fmt.Errorf("shrink drive %q: it and its snapshots use %d bytes, more than the %d their group would allow: %w",
			d.Name, u.UsedBytes, newLimit, domain.ErrValidation)
	}
	return nil
}

// snapshotSpaceCharged reports whether drive d's snapshot space counts against
// its owner's storage quota, which it does once the drive has a snapshot.
func (s *VMService) snapshotSpaceCharged(ctx context.Context, d *domain.Drive) (bool, error) {
	if s.driveSnapshots == nil {
		return false, nil
	}
	n, err := s.driveSnapshots.CountDriveSnapshots(ctx, d.ID)
	if err != nil {
		return false, fmt.Errorf("count snapshots of drive %q: %w", d.Name, err)
	}
	return n > 0, nil
}

// errUsageUnmeasured marks a volume whose usage can't be trusted.
var errUsageUnmeasured = errors.New("volume usage can't be measured")

// resizeVolumeUsage measures hot drive d's volume for a shrink. It prefers the
// quota reading (what the new limit is enforced against) and falls back to
// counting the volume's blocks. Untrusted quota numbers, or a backend that
// can't measure at all, are an error, never 0.
func (s *VMService) resizeVolumeUsage(ctx context.Context, d *domain.Drive) (uint64, error) {
	if m, ok := s.storage.(volumeUsageMeasurer); ok {
		if qc, ok := s.storage.(quotaConsistencyChecker); ok {
			bad, err := qc.QuotaInconsistent(ctx)
			switch {
			case err == nil && bad:
				return 0, fmt.Errorf("%w: quota numbers are inconsistent until a quota rescan: %w", errUsageUnmeasured, domain.ErrInvalidState)
			case err == nil, errors.Is(err, domain.ErrQuotaNotEnabled):
			default:
				return 0, fmt.Errorf("%w: check quota consistency: %w: %w", errUsageUnmeasured, err, domain.ErrInvalidState)
			}
		}
		used, err := m.MeasureVolumeUsage(ctx, d.Name)
		if err != nil {
			return 0, fmt.Errorf("%w: %w: %w", errUsageUnmeasured, err, domain.ErrInvalidState)
		}
		return used, nil
	}
	if u, ok := s.storage.(volumeUsager); ok {
		used, err := u.VolumeUsage(ctx, d.Name)
		if err != nil {
			return 0, fmt.Errorf("%w: %w: %w", errUsageUnmeasured, err, domain.ErrInvalidState)
		}
		return used, nil
	}
	return 0, fmt.Errorf("%w: the storage backend can't measure volumes: %w", errUsageUnmeasured, domain.ErrInvalidState)
}
