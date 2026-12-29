// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// volumeUsageMeasurer measures a volume for read-only reporting, preferring a
// cheap reading (such as a btrfs qgroup) over walking the volume's files.
type volumeUsageMeasurer interface {
	MeasureVolumeUsage(ctx context.Context, name string) (uint64, error)
}

// DriveStorageUsage measures this node's drives and their snapshots on disk for
// storage usage, with the caller's drive read rules applied per drive. Anything
// it cannot measure marks the reading unmeasured or unavailable, never 0.
func (s *VMService) DriveStorageUsage(ctx context.Context) (domain.DriveStorageReading, error) {
	var out domain.DriveStorageReading
	if s.driveStore == nil {
		return out, nil
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		out.Unavailable = true
		return out, nil
	}
	// VM root filesystems are not measured here.
	if vms, err := s.store.List(ctx, domain.VMFilter{}); err != nil {
		out.Unavailable = true
	} else if len(vms) > 0 {
		out.Unmeasured = true
	}
	access := s.driveAccess(ctx, driveReadCaps...)
	sp, hasGroups := s.snapshotSpaceStorage()
	var measure func(context.Context, string) (uint64, error)
	if m, ok := s.storage.(volumeUsageMeasurer); ok {
		measure = m.MeasureVolumeUsage
	} else if vu, ok := s.storage.(volumeUsager); ok {
		measure = vu.VolumeUsage
	}
	for _, d := range drives {
		if s.checkLocalNode("", d.NodeID) != nil {
			out.Unmeasured = true // another node holds it
			continue
		}
		var used uint64
		switch {
		case d.EffectiveTier() != domain.DriveTierHot:
			out.Unmeasured = true // a cold stream's size isn't measured
			continue
		case d.SnapshotQgroup != "" && hasGroups:
			u, err := sp.SnapshotUsage(ctx, d.SnapshotQgroup)
			if err != nil {
				log.Warn("storage usage: read the snapshot group", "drive", d.Name, "err", err)
				out.Unavailable = true
				continue
			}
			used = u.UsedBytes
		case measure != nil:
			n, err := measure(ctx, d.Name)
			if err != nil {
				log.Warn("storage usage: measure the drive", "drive", d.Name, "err", err)
				out.Unavailable = true
				continue
			}
			used = n
		default:
			out.Unmeasured = true
			continue
		}
		out.Drives = append(out.Drives, domain.DriveStorageEntry{
			ID: d.ID, Name: d.Name, Bytes: int64(used),
			Readable:    access.Operator() || access.Allows(d.Owner, d.Tags),
			Reclaimable: !d.Attached() && !d.CredentialProtected,
		})
	}
	return out, nil
}
