// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"time"
)

// DriveSnapshot is a read-only, crash-consistent snapshot of one drive plus
// its record. It outlives its drive: once the drive is deleted the snapshot
// keeps the drive's ID, name, owner and tags as they were then. See
// docs/drive-snapshots-design.md.
type DriveSnapshot struct {
	ID        string `json:"id"`
	DriveID   string `json:"drive_id"`
	DriveName string `json:"drive_name"`
	NodeID    string `json:"node_id,omitempty"`
	// Owner and Tags are the drive's when the snapshot was taken, replaced by
	// the drive's own when the drive is deleted.
	Owner string   `json:"owner,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	// SizeBytes is the drive's size when the snapshot was taken.
	SizeBytes uint64 `json:"size_bytes"`
	// Name is unique per drive among live snapshots.
	Name       string            `json:"name"`
	Kind       DriveSnapshotKind `json:"kind"`
	ScheduleID string            `json:"schedule_id,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	CreatedBy  string            `json:"created_by"`
	// ExpiresAt is when retention may remove the snapshot; nil never.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// ExclusiveBytes is the measured space only this snapshot holds, for
	// information only.
	ExclusiveBytes uint64 `json:"exclusive_bytes"`
	// DeletedAt, DeletedBy and DeleteReason are set on a tombstone: a
	// deleted snapshot whose record is kept for a while.
	DeletedAt    *time.Time                `json:"deleted_at,omitempty"`
	DeletedBy    string                    `json:"deleted_by,omitempty"`
	DeleteReason DriveSnapshotDeleteReason `json:"delete_reason,omitempty"`
	// DriveDeleted reports that the snapshot's drive no longer exists. The
	// service sets it; it is not stored.
	DriveDeleted bool `json:"drive_deleted,omitempty"`
}

// Deleted reports whether s is a tombstone.
func (s *DriveSnapshot) Deleted() bool { return s.DeletedAt != nil }

// DriveSnapshotKind says why a drive snapshot was taken.
type DriveSnapshotKind string

const (
	DriveSnapshotManual      DriveSnapshotKind = "manual"
	DriveSnapshotScheduled   DriveSnapshotKind = "scheduled"
	DriveSnapshotPreRollback DriveSnapshotKind = "pre-rollback"
	DriveSnapshotPreOffload  DriveSnapshotKind = "pre-offload"
	// DriveSnapshotPreDelete is taken before a drive with snapshots is
	// deleted. Neither schedules nor retention remove it.
	DriveSnapshotPreDelete DriveSnapshotKind = "pre-delete"
)

// Valid reports whether k is a known kind.
func (k DriveSnapshotKind) Valid() bool {
	switch k {
	case DriveSnapshotManual, DriveSnapshotScheduled, DriveSnapshotPreRollback, DriveSnapshotPreOffload, DriveSnapshotPreDelete:
		return true
	}
	return false
}

// DriveSnapshotDeleteReason says why a drive snapshot was deleted.
type DriveSnapshotDeleteReason string

const (
	DriveSnapshotDeletedByAdmin     DriveSnapshotDeleteReason = "admin"
	DriveSnapshotDeletedByRetention DriveSnapshotDeleteReason = "retention"
	DriveSnapshotDeletedBySchedule  DriveSnapshotDeleteReason = "schedule-deleted"
)

// DriveSnapshotTombstoneTTL is how long a deleted snapshot's record is kept.
const DriveSnapshotTombstoneTTL = 90 * 24 * time.Hour

// DriveSnapshotFilter selects drive snapshots to list.
type DriveSnapshotFilter struct {
	// DriveID limits the list to one drive's snapshots; empty lists all.
	DriveID string
	// ScheduleID limits the list to the snapshots one schedule took.
	ScheduleID string
	// Deleted lists tombstones instead of live snapshots.
	Deleted bool
}

// DriveSnapshotStore persists drive snapshot records.
type DriveSnapshotStore interface {
	// CreateDriveSnapshot stores a new record. A live snapshot of the same
	// drive with the same name fails with ErrAlreadyExists.
	CreateDriveSnapshot(ctx context.Context, s *DriveSnapshot) error
	// GetDriveSnapshot returns a snapshot by ID, tombstones included.
	GetDriveSnapshot(ctx context.Context, id string) (*DriveSnapshot, error)
	// ListDriveSnapshots returns the matching snapshots, newest first.
	ListDriveSnapshots(ctx context.Context, f DriveSnapshotFilter) ([]*DriveSnapshot, error)
	// CountDriveSnapshots counts a drive's live snapshots.
	CountDriveSnapshots(ctx context.Context, driveID string) (int, error)
	// UpdateDriveSnapshotExpiry sets or (nil) clears a live snapshot's
	// expiry. ErrNotFound if there is no such live snapshot.
	UpdateDriveSnapshotExpiry(ctx context.Context, id string, expiresAt *time.Time) error
	// TombstoneDriveSnapshot marks a live snapshot deleted. ErrNotFound if
	// there is no such live snapshot.
	TombstoneDriveSnapshot(ctx context.Context, id string, at time.Time, by string, reason DriveSnapshotDeleteReason) error
	// RemoveDriveSnapshotRecord deletes a record outright, for a snapshot
	// whose creation failed.
	RemoveDriveSnapshotRecord(ctx context.Context, id string) error
	// RecordDriveDeleted copies the drive's name, owner and tags onto all
	// of its snapshots, tombstones included, as the drive is deleted.
	RecordDriveDeleted(ctx context.Context, driveID, driveName, owner string, tags []string) error
	// UpdateDriveSnapshotExclusiveBytes records a live snapshot's measured
	// exclusive bytes. A missing or deleted snapshot is no error.
	UpdateDriveSnapshotExclusiveBytes(ctx context.Context, id string, bytes uint64) error
	// SetDriveSnapshotSpace sets a drive's own snapshot space (0 = its
	// size). ErrNotFound if there is no such drive.
	SetDriveSnapshotSpace(ctx context.Context, driveID string, bytes uint64) error
	// SetDriveSnapshotQgroup records the level-1 qgroup holding a drive and
	// its snapshots. ErrNotFound if there is no such drive.
	SetDriveSnapshotQgroup(ctx context.Context, driveID, qgroup string) error
	// PurgeDriveSnapshotTombstones removes the records of snapshots deleted
	// before cutoff, and returns how many it removed.
	PurgeDriveSnapshotTombstones(ctx context.Context, cutoff time.Time) (int, error)
}

// SnapshotGroupUsage is what a drive's snapshot group holds and may hold.
type SnapshotGroupUsage struct {
	// UsedBytes is the group's exclusive bytes: the drive and its
	// snapshots, with what they share counted once.
	UsedBytes uint64
	// LimitBytes is the group's exclusive limit; 0 means none.
	LimitBytes uint64
}

// DriveSnapshotSpace is implemented by storage backends that can bound the
// space a drive's snapshots use (btrfs with the quota helper): a level-1
// qgroup holds the drive and all of its snapshots, and its exclusive bytes
// are limited to the drive's size plus its snapshot space. Writes to the
// drive fail once the group is full; no snapshot is ever deleted to make
// room. Backends without it charge only the declared quota.
type DriveSnapshotSpace interface {
	// EnsureSnapshotGroup creates the drive's snapshot group if it is
	// missing, sets its limit, and puts the drive's volume into it.
	// Putting an existing volume in rescans the filesystem's quota numbers
	// once, which can take a while. It returns the group's qgroup ID, or ""
	// when quotas are off (nothing is enforced then).
	EnsureSnapshotGroup(ctx context.Context, volumeName, driveID string, limitBytes uint64) (qgroup string, err error)
	// LimitSnapshotGroup changes the limit of an existing snapshot group.
	LimitSnapshotGroup(ctx context.Context, qgroup string, limitBytes uint64) error
	// SnapshotUsage reports a snapshot group's usage and limit.
	SnapshotUsage(ctx context.Context, qgroup string) (SnapshotGroupUsage, error)
	// DriveSnapshotExclusiveBytes measures the bytes only this snapshot
	// holds.
	DriveSnapshotExclusiveBytes(ctx context.Context, driveID, snapID string) (uint64, error)
}

// VolumeFullCopier is implemented by storage backends whose snapshot groups
// make a copy-on-write clone of a grouped volume unsafe for the quota
// numbers (btrfs with the quota helper). A clone of a volume in a snapshot
// group is then a full copy sharing no data with the source, made only when
// the caller allows it.
type VolumeFullCopier interface {
	// VolumeInSnapshotGroup reports whether the volume is in a snapshot
	// group.
	VolumeInSnapshotGroup(ctx context.Context, volumeName string) (bool, error)
	// DriveSnapshotInSnapshotGroup reports whether the drive snapshot's own
	// subvolume is in a snapshot group. It is judged on the snapshot, not
	// its drive, which may be deleted or replaced by another of that name.
	DriveSnapshotInSnapshotGroup(ctx context.Context, driveID, snapID string) (bool, error)
	// FullCopyVolume copies volume src into a new volume dest that shares
	// no data with it, materialising at most maxBytes and limited to
	// sizeBytes. It fails with ErrInvalidState when the filesystem lacks
	// room for it.
	FullCopyVolume(ctx context.Context, src, dest string, maxBytes, sizeBytes uint64) error
	// FullCopyVolumeSnapshot is FullCopyVolume from an existing read-only
	// volume snapshot (see SnapshotVolume).
	FullCopyVolumeSnapshot(ctx context.Context, snapshotName, dest string, maxBytes, sizeBytes uint64) error
	// FullCopyFromDriveSnapshot is FullCopyVolume from a drive snapshot.
	FullCopyFromDriveSnapshot(ctx context.Context, driveID, snapID, dest string, maxBytes, sizeBytes uint64) error
}

// SnapshotGroupDetacher is implemented by storage backends with snapshot
// groups. A drive that joined its group before it had a snapshot (older
// versions did so at creation) is taken back out, so it starts ungrouped
// again.
type SnapshotGroupDetacher interface {
	// DetachSnapshotGroup takes the drive's volume out of its snapshot
	// group and destroys the group. It refuses while the group has any
	// other member, such as a snapshot. Being out already is no error.
	DetachSnapshotGroup(ctx context.Context, volumeName, driveID string) error
}
