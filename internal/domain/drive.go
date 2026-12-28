// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// Drive represents a persistent data volume backed by a btrfs subvolume.
//
// A drive may be attached to any number of VMs read-only plus at most one
// VM writable. Attachments lists them, ordered by VM ID; it is empty when
// the drive is detached.
type Drive struct {
	ID     string `json:"id"`
	NodeID string `json:"node_id,omitempty"`
	Owner  string `json:"owner,omitempty"`
	// Tags put the drive in the vm_scope of rules naming one of them, as tags
	// do for VMs. Only an operator changes them once the drive exists.
	Tags        []string          `json:"tags,omitempty"`
	Name        string            `json:"name"`
	SizeBytes   uint64            `json:"size_bytes"`
	MountPath   string            `json:"mount_path"` // where it mounts inside the VM
	Attachments []DriveAttachment `json:"attachments"`
	CreatedAt   time.Time         `json:"created_at"`
	// Tier says where the drive's data lives: on the hot volume backend or
	// as a send stream in the cold drive store. Empty means hot.
	Tier DriveTier `json:"tier,omitempty"`
	// PinHot keeps the drive on the hot tier: idle tiering never moves it.
	PinHot bool `json:"pin_hot,omitempty"`
	// TierUpdatedAt is when Tier last changed; nil if it never did.
	TierUpdatedAt *time.Time `json:"tier_updated_at,omitempty"`
	// SnapshotSpaceBytes is the drive's own snapshot space setting: how
	// much its snapshots may hold beyond its size. 0 means the drive's size.
	// Schedules that match the drive take precedence (see
	// docs/drive-snapshots-design.md, rule 9).
	SnapshotSpaceBytes uint64 `json:"snapshot_space_bytes,omitempty"`
	// SnapshotQgroup is the level-1 qgroup that holds the drive and its
	// snapshots, empty until the first snapshot (or with quotas off).
	SnapshotQgroup string `json:"snapshot_qgroup,omitempty"`
	// CredentialProtected marks a drive that holds, held or is about to
	// hold a private key. It is set before any key is made and stays set
	// until the drive is deleted: such a drive is never snapshotted, cloned,
	// exported, offloaded or moved, and mounts read-only in one VM only.
	CredentialProtected bool `json:"credential_protected,omitempty"`
	// CredentialVMID is the one VM a protected drive may be attached to;
	// empty until its first read-only attachment.
	CredentialVMID string `json:"credential_vm_id,omitempty"`
	// Snapshots summarises the drive's snapshots and their space. The
	// service fills it in for responses; it is not stored.
	Snapshots *DriveSnapshotSummary `json:"-"`
}

// DriveSnapshotSummary is what a drive response says about its snapshots.
type DriveSnapshotSummary struct {
	Count int
	// SpaceBytes is the effective snapshot space: the largest of the
	// matching schedules', else the drive's own setting, else its size.
	SpaceBytes uint64
	// Full reports that the drive's snapshot group is full, so writes to
	// the drive fail until an admin raises the space or deletes snapshots.
	Full bool
}

// DriveTier is the storage tier a drive's data lives on.
type DriveTier string

const (
	// DriveTierHot: the drive is a volume on the hot backend, ready to mount.
	DriveTierHot DriveTier = "hot"
	// DriveTierCold: the drive is a send stream in the cold drive store and
	// has no hot volume. It is staged back before anything uses it.
	DriveTierCold DriveTier = "cold"
	// DriveTierMigratingToCold: the hot volume is being written to the cold
	// store.
	DriveTierMigratingToCold DriveTier = "migrating_to_cold"
	// DriveTierMigratingToHot: the cold stream is being received into a hot
	// volume.
	DriveTierMigratingToHot DriveTier = "migrating_to_hot"
)

// Valid reports whether t is a known tier (empty counts as hot).
func (t DriveTier) Valid() bool {
	switch t {
	case "", DriveTierHot, DriveTierCold, DriveTierMigratingToCold, DriveTierMigratingToHot:
		return true
	}
	return false
}

// EffectiveTier returns the drive's tier, with empty reported as hot.
func (d *Drive) EffectiveTier() DriveTier {
	if d.Tier == "" {
		return DriveTierHot
	}
	return d.Tier
}

// DriveAttachment is one VM's attachment of a drive.
type DriveAttachment struct {
	VMID     string `json:"vm_id"`
	ReadOnly bool   `json:"read_only"` // mount mode for this VM
}

// Attached reports whether the drive is attached to any VM.
func (d *Drive) Attached() bool { return len(d.Attachments) > 0 }

// Attachment returns the attachment of the drive to vmID, if any.
func (d *Drive) Attachment(vmID string) (DriveAttachment, bool) {
	for _, a := range d.Attachments {
		if a.VMID == vmID {
			return a, true
		}
	}
	return DriveAttachment{}, false
}

// Writer returns the drive's writable attachment, if any.
func (d *Drive) Writer() (DriveAttachment, bool) {
	for _, a := range d.Attachments {
		if !a.ReadOnly {
			return a, true
		}
	}
	return DriveAttachment{}, false
}

// ReadOnlyFor reports whether the drive is mounted read-only in vmID.
func (d *Drive) ReadOnlyFor(vmID string) bool {
	a, _ := d.Attachment(vmID)
	return a.ReadOnly
}

// PrimaryVMID returns the writer's VM ID, else the first read-only
// attachment's VM ID, else "". It suits places that can show only one VM.
func (d *Drive) PrimaryVMID() string {
	if w, ok := d.Writer(); ok {
		return w.VMID
	}
	if len(d.Attachments) > 0 {
		return d.Attachments[0].VMID
	}
	return ""
}

// CreateDriveParams holds parameters for creating a new drive.
type CreateDriveParams struct {
	Owner     string
	Name      string // unique name
	Size      string // "1G", "500Mi", or raw bytes
	MountPath string // e.g. "/data"
	Tags      []string
}
