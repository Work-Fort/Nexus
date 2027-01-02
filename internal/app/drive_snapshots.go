// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Drive snapshots: read-only, crash-consistent snapshots of one drive that
// outlive the drive and that the drive's own VM can't delete. See
// docs/drive-snapshots-design.md.

// WithDriveSnapshotStore enables drive snapshots, recorded in ds. They also
// need a storage backend that supports them (btrfs).
func WithDriveSnapshotStore(ds domain.DriveSnapshotStore) func(*VMService) {
	return func(s *VMService) { s.driveSnapshots = ds }
}

// driveSnapshotTimeFormat stamps generated snapshot names (UTC). It is short
// enough that "pre-delete-<stamp>" is a valid name (at most 24 characters).
const driveSnapshotTimeFormat = "060102-150405"

func (s *VMService) driveSnapshotsEnabled() error {
	if s.storage == nil || s.driveStore == nil || s.driveSnapshots == nil {
		return fmt.Errorf("drive snapshots not enabled: %w", domain.ErrValidation)
	}
	return nil
}

// snapshotNow is the time drive snapshot records use.
func (s *VMService) snapshotNow() time.Time { return s.clock.now().UTC() }

// CreateDriveSnapshotParams are the inputs of CreateDriveSnapshot.
type CreateDriveSnapshotParams struct {
	DriveRef string // drive name or ID
	// Name is unique among the drive's live snapshots; empty generates
	// "manual-<yymmdd-hhmmss UTC>".
	Name string
	// ExpiresIn, when positive, lets retention remove the snapshot that long
	// after it was taken. Zero means it never expires.
	ExpiresIn time.Duration
}

// CreateDriveSnapshot takes a manual snapshot of a drive. It needs drive:create
// on the drive, and works also while the drive is attached writable to a
// running VM: the snapshot is crash-consistent. A cold drive is staged back
// first.
func (s *VMService) CreateDriveSnapshot(ctx context.Context, p CreateDriveSnapshotParams) (*domain.DriveSnapshot, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	if p.ExpiresIn < 0 {
		return nil, fmt.Errorf("expires_in must not be negative: %w", domain.ErrValidation)
	}
	d, err := s.driveStore.ResolveDrive(ctx, p.DriveRef)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return nil, err
	}
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, d.ID, true); err != nil {
		return nil, err
	}
	if err := s.checkLocalNode("drive "+d.Name, d.NodeID); err != nil {
		return nil, err
	}
	unlockCustody := s.lockCustody(d.ID)
	defer unlockCustody()
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return nil, err
	}
	if err := refuseProtected(d, "snapshot"); err != nil {
		return nil, err
	}
	now := s.snapshotNow()
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = "manual-" + now.Format(driveSnapshotTimeFormat)
	}
	if err := nxid.ValidateName(name); err != nil {
		return nil, fmt.Errorf("invalid snapshot name: %v: %w", err, domain.ErrValidation)
	}
	var expires *time.Time
	if p.ExpiresIn > 0 {
		t := now.Add(p.ExpiresIn)
		expires = &t
	}

	// The volume must be hot, and stays so while it is snapshotted.
	release, err := s.holdDriveHot(ctx, d)
	if err != nil {
		return nil, err
	}
	defer release()
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return nil, err
	}
	// The first snapshot starts charging the drive's snapshot space, which
	// must fit the caller's storage quota.
	quota, err := s.reserveFirstSnapshotSpace(ctx, d)
	if err != nil {
		return nil, err
	}
	if quota != nil {
		defer quota.release()
	}
	return s.takeDriveSnapshot(ctx, d, name, domain.DriveSnapshotManual, "", expires)
}

// takeDriveSnapshot snapshots hot drive d and records it, under scheduleID
// if set. The caller keeps the drive hot (its tier lock, when tiering is
// configured).
func (s *VMService) takeDriveSnapshot(ctx context.Context, d *domain.Drive, name string, kind domain.DriveSnapshotKind, scheduleID string, expires *time.Time) (*domain.DriveSnapshot, error) {
	// Fail closed on the stored state, whatever the caller read.
	if cur, err := s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return nil, err
	} else if err := refuseProtected(cur, "snapshot"); err != nil {
		return nil, err
	}
	existing, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{DriveID: d.ID})
	if err != nil {
		return nil, fmt.Errorf("list drive snapshots: %w", err)
	}
	for _, e := range existing {
		if e.Name == name {
			return nil, fmt.Errorf("drive %q already has a snapshot named %q: %w", d.Name, name, domain.ErrAlreadyExists)
		}
	}
	snap := &domain.DriveSnapshot{
		ID:         nxid.New(),
		DriveID:    d.ID,
		DriveName:  d.Name,
		NodeID:     d.NodeID,
		Owner:      d.Owner,
		Tags:       d.Tags,
		SizeBytes:  d.SizeBytes,
		Name:       name,
		Kind:       kind,
		ScheduleID: scheduleID,
		CreatedAt:  s.snapshotNow(),
		CreatedBy:  snapshotActor(ctx),
		ExpiresAt:  expires,
	}
	if snap.NodeID == "" {
		snap.NodeID = s.nodeID()
	}
	// The drive and all of its snapshots share one bounded snapshot group;
	// the new snapshot joins it as it is created.
	if err := s.joinSnapshotGroup(ctx, d); err != nil {
		return nil, fmt.Errorf("snapshot space of drive %s: %w", d.Name, err)
	}
	// The data first: a crash before the record leaves an unlisted
	// snapshot, never a record without data.
	if err := s.storage.SnapshotDrive(ctx, d.Name, d.ID, snap.ID); err != nil {
		return nil, fmt.Errorf("snapshot drive %s: %w", d.Name, err)
	}
	if err := s.driveSnapshots.CreateDriveSnapshot(ctx, snap); err != nil {
		if derr := s.storage.DeleteDriveSnapshot(context.WithoutCancel(ctx), d.ID, snap.ID); derr != nil {
			log.Warn("drive snapshot: remove the snapshot of a failed record", "drive", d.Name, "snapshot", snap.ID, "err", derr)
		}
		return nil, fmt.Errorf("record drive snapshot: %w", err)
	}
	log.Info("drive snapshot created", "id", snap.ID, "drive", d.Name, "drive_id", d.ID, "name", snap.Name,
		"kind", snap.Kind, "schedule_id", snap.ScheduleID, "expires_at", expiryForLog(snap.ExpiresAt), "principal", snap.CreatedBy)
	return snap, nil
}

// expiryForLog is a snapshot expiry as it is logged. The logger calls String on
// a *time.Time even when it is nil, which panics, so never log the pointer.
func expiryForLog(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

// checkLocalNode refuses an action on something that lives on another node.
// Records made before the node had an ID carry none and pass.
func (s *VMService) checkLocalNode(what, nodeID string) error {
	if self := s.nodeID(); nodeID != "" && self != "" && nodeID != self {
		return fmt.Errorf("%s lives on node %s, not on this node (%s): %w", what, nodeID, self, domain.ErrInvalidState)
	}
	return nil
}

// snapshotScope returns the owner and tags that authorize snap: those of its
// drive while the drive exists, else the recorded ones. drives maps drive IDs
// to live drives; nil looks the drive up.
func (s *VMService) snapshotScope(ctx context.Context, snap *domain.DriveSnapshot, drives map[string]*domain.Drive) (*domain.Drive, error) {
	var d *domain.Drive
	if drives != nil {
		d = drives[snap.DriveID]
	} else {
		var err error
		d, err = s.driveStore.GetDrive(ctx, snap.DriveID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	}
	snap.DriveDeleted = d == nil
	if d == nil {
		return &domain.Drive{ID: snap.DriveID, Name: snap.DriveName, Owner: snap.Owner, Tags: snap.Tags}, nil
	}
	return d, nil
}

// authorizeSnapshot checks that access covers snap's drive, and reports the
// drive (live, or as recorded) for errors.
func (s *VMService) authorizeSnapshot(ctx context.Context, snap *domain.DriveSnapshot, access domain.DriveAccess, caps []string) (*domain.Drive, error) {
	d, err := s.snapshotScope(ctx, snap, nil)
	if err != nil {
		return nil, err
	}
	if !access.Allows(d.Owner, d.Tags) {
		return nil, errDriveOutOfScope(d, caps)
	}
	return d, nil
}

// getLiveSnapshot returns snapshot id unless it is missing or deleted.
func (s *VMService) getLiveSnapshot(ctx context.Context, id string) (*domain.DriveSnapshot, error) {
	snap, err := s.driveSnapshots.GetDriveSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	if snap.Deleted() {
		return nil, fmt.Errorf("drive snapshot %s was deleted: %w", id, domain.ErrNotFound)
	}
	return snap, nil
}

// ListDriveSnapshots returns the drive snapshots the caller may read, newest
// first: those of driveRef (a live drive's name or ID, or a deleted drive's
// recorded name or ID), or of every drive when it is empty. deleted lists
// tombstones instead. Snapshots outside the caller's scope are left out.
func (s *VMService) ListDriveSnapshots(ctx context.Context, driveRef string, deleted bool) ([]*domain.DriveSnapshot, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	filter := domain.DriveSnapshotFilter{Deleted: deleted}
	byRecord := ""
	if driveRef != "" {
		if d, err := s.driveStore.ResolveDrive(ctx, driveRef); err == nil {
			filter.DriveID = d.ID
		} else if errors.Is(err, domain.ErrNotFound) {
			byRecord = driveRef
		} else {
			return nil, err
		}
	}
	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, filter)
	if err != nil {
		return nil, err
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return nil, err
	}
	live := make(map[string]*domain.Drive, len(drives))
	for _, d := range drives {
		live[d.ID] = d
	}
	access := s.driveAccess(ctx, driveReadCaps...)
	out := []*domain.DriveSnapshot{}
	for _, snap := range snaps {
		if byRecord != "" && snap.DriveID != byRecord && (snap.DriveName != byRecord || live[snap.DriveID] != nil) {
			continue
		}
		d, err := s.snapshotScope(ctx, snap, live)
		if err != nil {
			return nil, err
		}
		if access.Allows(d.Owner, d.Tags) {
			out = append(out, snap)
		}
	}
	return out, nil
}

// GetDriveSnapshot returns a drive snapshot, tombstones included, if the
// caller may read its drive.
func (s *VMService) GetDriveSnapshot(ctx context.Context, id string) (*domain.DriveSnapshot, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	snap, err := s.driveSnapshots.GetDriveSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.authorizeSnapshot(ctx, snap, s.driveAccess(ctx, driveReadCaps...), driveReadCaps); err != nil {
		return nil, err
	}
	return snap, nil
}

// RestoreDriveSnapshotParams are the inputs of RestoreDriveSnapshot.
type RestoreDriveSnapshotParams struct {
	SnapshotID string
	Name       string // the new drive's name
	// MountPath defaults to the source drive's; it is required when the
	// source drive was deleted.
	MountPath string
	Owner     string // as for a new drive
	Tags      []string
	// AllowFullCopy permits a full copy (btrfs send | receive) of a
	// snapshot in a snapshot group, where a copy-on-write clone would leave
	// the quota numbers inconsistent. Without it such a restore fails with
	// domain.ErrInvalidState before anything is copied.
	AllowFullCopy bool
}

// RestoreDriveSnapshot makes a new writable drive from a snapshot, also when
// the snapshot's drive was deleted. It needs drive:create on the source
// drive, and the new drive is checked like any new drive. The new drive gets
// the source drive's size (the recorded size once the drive is deleted).
func (s *VMService) RestoreDriveSnapshot(ctx context.Context, p RestoreDriveSnapshotParams) (*domain.Drive, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	if p.Name == "" {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(p.Name); err != nil {
		return nil, fmt.Errorf("invalid name: %v: %w", err, domain.ErrValidation)
	}
	snap, err := s.getLiveSnapshot(ctx, p.SnapshotID)
	if err != nil {
		return nil, err
	}
	src, err := s.authorizeSnapshot(ctx, snap, s.driveAccess(ctx, driveChangeCaps...), driveChangeCaps)
	if err != nil {
		return nil, err
	}
	if err := s.checkLocalNode("drive snapshot "+snap.ID, snap.NodeID); err != nil {
		return nil, err
	}
	tags, err := validateDriveTags(p.Tags)
	if err != nil {
		return nil, err
	}
	if existing, err := s.driveStore.GetDriveByName(ctx, p.Name); err == nil && existing != nil {
		return nil, fmt.Errorf("drive name %q: %w", p.Name, domain.ErrAlreadyExists)
	}
	sizeBytes, mountPath := snap.SizeBytes, strings.TrimSpace(p.MountPath)
	if !snap.DriveDeleted {
		sizeBytes = src.SizeBytes
		if mountPath == "" {
			mountPath = src.MountPath
		}
	}
	if mountPath == "" {
		return nil, fmt.Errorf("mount_path is required: drive %q was deleted: %w", snap.DriveName, domain.ErrValidation)
	}
	if err := domain.CheckNotSecretsPath("mount_path", mountPath); err != nil {
		return nil, err
	}

	owner := strings.TrimSpace(p.Owner)
	if owner == "" {
		owner = src.Owner
	}
	principal, hasPrincipal := domain.PrincipalFromContext(ctx)
	isNonLoopback := hasPrincipal && !(principal.AuthMethod == "loopback" && principal.Subject == "loopback")
	if strings.TrimSpace(p.Owner) == "" && isNonLoopback && principal.Subject != "" {
		owner = principal.Subject
	}
	var admit func() error
	if pe := s.currentPolicy(); pe.Bound() && isNonLoopback {
		if owner, err = policyOwner(pe, principal, p.Owner); err != nil {
			return nil, err
		}
		admit = func() error { return s.enforceDrivePolicyQuotas(ctx, pe, principal, sizeBytes) }
	}
	if err := s.authorizeNewDrive(ctx, owner, tags); err != nil {
		return nil, err
	}
	quota, err := s.reserveQuota(owner, quotaUsage{storage: int64(sizeBytes)}, admit)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	// A snapshot in its drive's group can't be CoW-cloned without sharing
	// the group's data outside it: copy it when allowed, else refuse before
	// touching storage. An ungrouped snapshot is always a CoW clone.
	fc, canCopy := s.storage.(domain.VolumeFullCopier)
	grouped := false
	if canCopy {
		// Judge the snapshot's own subvolume: its drive may be deleted, or
		// its name reused by another drive.
		if grouped, err = fc.DriveSnapshotInSnapshotGroup(ctx, snap.DriveID, snap.ID); err != nil {
			return nil, fmt.Errorf("snapshot group of drive snapshot %s: %w", snap.ID, err)
		}
	}
	if grouped && !p.AllowFullCopy {
		return nil, fmt.Errorf("snapshot %s is in the snapshot group of drive %q, so a copy-on-write restore would share data with it; "+
			"set allow_full_copy to restore it as a full copy: %w", snap.ID, snap.DriveName, domain.ErrInvalidState)
	}
	if grouped {
		err = fc.FullCopyFromDriveSnapshot(ctx, snap.DriveID, snap.ID, p.Name, sizeBytes, sizeBytes)
	} else {
		err = s.storage.CloneFromDriveSnapshot(ctx, snap.DriveID, snap.ID, p.Name)
	}
	if err != nil {
		return nil, fmt.Errorf("restore drive snapshot %s into %s: %w", snap.ID, p.Name, err)
	}
	cleanup := func() {
		if err := s.storage.DeleteVolume(context.WithoutCancel(ctx), p.Name); err != nil {
			log.Warn("restore drive snapshot: remove the new volume", "drive", p.Name, "err", err)
		}
	}
	if err := s.storage.SetVolumeQuota(ctx, p.Name, sizeBytes); err != nil {
		cleanup()
		return nil, fmt.Errorf("limit restored drive %s: %w", p.Name, err)
	}
	d := &domain.Drive{
		ID:        nxid.New(),
		NodeID:    s.nodeID(),
		Owner:     owner,
		Tags:      tags,
		Name:      p.Name,
		SizeBytes: sizeBytes,
		MountPath: mountPath,
		CreatedAt: time.Now().UTC(),
	}
	if err := quota.commit(func() error { return s.driveStore.CreateDrive(ctx, d) }); err != nil {
		cleanup()
		return nil, fmt.Errorf("persist restored drive: %w", err)
	}
	s.syncDrive(ctx, d)
	log.Info("drive snapshot restored", "snapshot", snap.ID, "source_drive", snap.DriveName, "source_drive_id", snap.DriveID,
		"drive", d.Name, "id", d.ID, "owner", d.Owner, "principal", principalName(ctx))
	return d, nil
}

// authorizeSnapshotAdmin returns live snapshot id once the caller holds
// drive:snapshot-admin for its drive.
func (s *VMService) authorizeSnapshotAdmin(ctx context.Context, id string) (*domain.DriveSnapshot, error) {
	snap, err := s.getLiveSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	p, pe := s.CallerPolicy(ctx)
	caps := []string{domain.CapDriveSnapshotAdmin}
	if _, err := s.authorizeSnapshot(ctx, snap, pe.DriveSnapshotAdminAccess(p), caps); err != nil {
		return nil, err
	}
	return snap, nil
}

// SetDriveSnapshotExpiry sets when retention may remove a snapshot; nil means
// never. It needs drive:snapshot-admin for the snapshot's drive.
func (s *VMService) SetDriveSnapshotExpiry(ctx context.Context, id string, expiresAt *time.Time) (*domain.DriveSnapshot, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	snap, err := s.authorizeSnapshotAdmin(ctx, id)
	if err != nil {
		return nil, err
	}
	if expiresAt != nil {
		t := expiresAt.UTC()
		expiresAt = &t
	}
	if err := s.driveSnapshots.UpdateDriveSnapshotExpiry(ctx, snap.ID, expiresAt); err != nil {
		return nil, err
	}
	log.Info("drive snapshot expiry changed", "id", snap.ID, "drive", snap.DriveName, "drive_id", snap.DriveID,
		"from", expiryForLog(snap.ExpiresAt), "to", expiryForLog(expiresAt), "principal", principalName(ctx))
	snap.ExpiresAt = expiresAt
	return snap, nil
}

// DeleteDriveSnapshot deletes a snapshot's data and keeps its record as a
// tombstone. It needs drive:snapshot-admin for the snapshot's drive, so the
// identity that took a snapshot can't, by itself, delete it.
func (s *VMService) DeleteDriveSnapshot(ctx context.Context, id string) error {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return err
	}
	snap, err := s.authorizeSnapshotAdmin(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkLocalNode("drive snapshot "+snap.ID, snap.NodeID); err != nil {
		return err
	}
	return s.removeDriveSnapshot(ctx, snap, principalName(ctx), domain.DriveSnapshotDeletedByAdmin)
}

// PurgeDriveSnapshotTombstones removes the records of snapshots deleted more
// than domain.DriveSnapshotTombstoneTTL ago. The daemon calls it.
func (s *VMService) PurgeDriveSnapshotTombstones(ctx context.Context) (int, error) {
	if s.driveSnapshots == nil {
		return 0, nil
	}
	n, err := s.driveSnapshots.PurgeDriveSnapshotTombstones(ctx, s.snapshotNow().Add(-domain.DriveSnapshotTombstoneTTL))
	if err != nil {
		return 0, err
	}
	if n > 0 {
		log.Info("drive snapshot tombstones removed", "count", n, "principal", "daemon")
	}
	return n, nil
}

// preDeleteSnapshotLocked takes the pre-delete snapshot of drive d, which is
// about to be deleted, if it has snapshots or a schedule matches it. A cold
// drive is staged back for it. The caller holds the drive's tier lock when
// tiering is configured. A failure must stop the deletion.
func (s *VMService) preDeleteSnapshotLocked(ctx context.Context, d *domain.Drive) error {
	// A protected drive is never copied, not even on its way out.
	if s.driveSnapshots == nil || d.CredentialProtected {
		return nil
	}
	n, err := s.driveSnapshots.CountDriveSnapshots(ctx, d.ID)
	if err != nil {
		return fmt.Errorf("count snapshots of drive %q: %w", d.Name, err)
	}
	if n == 0 && !s.driveScheduled(ctx, d) {
		return nil
	}
	if d.EffectiveTier() != domain.DriveTierHot {
		if s.tiering == nil {
			return fmt.Errorf("drive %q is %s and needs a pre-delete snapshot, but drive tiering is off: %w",
				d.Name, d.EffectiveTier(), domain.ErrInvalidState)
		}
		if err := s.stageHotLocked(ctx, d); err != nil {
			return fmt.Errorf("stage drive %q back for its pre-delete snapshot: %w", d.Name, err)
		}
	}
	name := "pre-delete-" + s.snapshotNow().Format(driveSnapshotTimeFormat)
	if _, err := s.takeDriveSnapshot(ctx, d, name, domain.DriveSnapshotPreDelete, "", nil); err != nil {
		return fmt.Errorf("take the pre-delete snapshot of drive %q: %w", d.Name, err)
	}
	return nil
}

// recordDriveDeleted keeps drive d's name, owner and tags on its snapshots,
// which outlive it. It runs before the drive's data goes, so a failure stops
// the deletion.
func (s *VMService) recordDriveDeleted(ctx context.Context, d *domain.Drive) error {
	if s.driveSnapshots == nil {
		return nil
	}
	if err := s.driveSnapshots.RecordDriveDeleted(ctx, d.ID, d.Name, d.Owner, d.Tags); err != nil {
		return fmt.Errorf("keep drive %q on its snapshots: %w", d.Name, err)
	}
	return nil
}
