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
	// PurgeDriveSnapshotTombstones removes the records of snapshots deleted
	// before cutoff, and returns how many it removed.
	PurgeDriveSnapshotTombstones(ctx context.Context, cutoff time.Time) (int, error)
}
