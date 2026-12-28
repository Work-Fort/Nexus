// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Snapshot schedules and retention: schedules are runtime settings that
// drive:snapshot-admin manages; the daemon runs them on the drives' node and
// is the only one that expires snapshots. See docs/drive-snapshots-design.md,
// rules 3, 6, 7, 8 and 11.

// WithDriveSnapshotScheduleStore enables snapshot schedules, kept in ss.
func WithDriveSnapshotScheduleStore(ss domain.DriveSnapshotScheduleStore) func(*VMService) {
	return func(s *VMService) { s.driveSchedules = ss }
}

// driveSnapshotSchedulerTick is how often the daemon looks for due schedules
// and expired snapshots. Schedules run at most this late.
const driveSnapshotSchedulerTick = 30 * time.Second

// daemonPrincipal is the principal recorded for what the daemon does by
// itself: schedule runs and expiry.
const daemonPrincipal = "daemon"

type snapshotActorKey struct{}

// asDaemon marks ctx as the daemon acting on its own, for the records and
// the log.
func asDaemon(ctx context.Context) context.Context {
	return context.WithValue(ctx, snapshotActorKey{}, daemonPrincipal)
}

// snapshotActor is who a snapshot change is recorded for: the daemon, or
// the caller.
func snapshotActor(ctx context.Context) string {
	if a, ok := ctx.Value(snapshotActorKey{}).(string); ok {
		return a
	}
	return principalName(ctx)
}

// driveSchedulerState serializes scheduler passes with schedule deletion, so
// a pass never takes a snapshot for a schedule that is being deleted.
type driveSchedulerState struct {
	mu sync.Mutex
}

func (s *VMService) driveSchedulesEnabled() error {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return err
	}
	if s.driveSchedules == nil {
		return fmt.Errorf("snapshot schedules not enabled: %w", domain.ErrValidation)
	}
	return nil
}

// DriveSnapshotScheduleParams are the settings of a snapshot schedule. On
// update, nil fields keep their value.
type DriveSnapshotScheduleParams struct {
	Name *string
	// The selector: Drive (a drive's name or ID), Owner and/or Tags, or All.
	// On update, setting any of them replaces the whole selector.
	Drive *string
	Owner *string
	Tags  *[]string
	All   *bool

	Interval           *time.Duration
	Offset             *time.Duration
	Keep               *int
	MaxAge             *time.Duration
	SnapshotSpaceBytes *uint64
	Enabled            *bool
}

func (p DriveSnapshotScheduleParams) setsSelector() bool {
	return p.Drive != nil || p.Owner != nil || p.Tags != nil || p.All != nil
}

// applyDriveSnapshotScheduleParams sets p's fields on sc and validates the
// result.
func (s *VMService) applyDriveSnapshotScheduleParams(ctx context.Context, sc *domain.DriveSnapshotSchedule, p DriveSnapshotScheduleParams) error {
	if p.Name != nil {
		sc.Name = strings.TrimSpace(*p.Name)
	}
	if err := nxid.ValidateName(sc.Name); err != nil {
		return fmt.Errorf("invalid schedule name %q: %v: %w", sc.Name, err, domain.ErrValidation)
	}
	if len(sc.Name) > maxDriveScheduleNameLen {
		return fmt.Errorf("invalid schedule name %q: at most %d characters, so its snapshot names (<schedule>-<UTC timestamp>) stay valid: %w",
			sc.Name, maxDriveScheduleNameLen, domain.ErrValidation)
	}
	if err := nxid.ValidateName(scheduledSnapshotName(sc.Name, time.Time{})); err != nil {
		return fmt.Errorf("invalid schedule name %q: its snapshot names would be invalid: %v: %w", sc.Name, err, domain.ErrValidation)
	}
	if p.setsSelector() {
		sc.DriveID, sc.Owner, sc.Tags, sc.AllDrives = "", "", nil, false
		selectors := 0
		if p.Drive != nil && strings.TrimSpace(*p.Drive) != "" {
			d, err := s.driveStore.ResolveDrive(ctx, strings.TrimSpace(*p.Drive))
			if err != nil {
				return err
			}
			sc.DriveID = d.ID
			selectors++
		}
		owner := ""
		if p.Owner != nil {
			owner = strings.TrimSpace(*p.Owner)
		}
		var tags []string
		if p.Tags != nil {
			var err error
			if tags, err = validateDriveTags(*p.Tags); err != nil {
				return err
			}
		}
		if owner != "" || len(tags) > 0 {
			sc.Owner, sc.Tags = owner, tags
			selectors++
		}
		if p.All != nil && *p.All {
			sc.AllDrives = true
			selectors++
		}
		if selectors != 1 {
			return fmt.Errorf("a schedule selects drives by exactly one of: drive, owner and/or tags, or all: %w", domain.ErrValidation)
		}
	}
	if p.Interval != nil {
		sc.Interval = *p.Interval
	}
	if p.Offset != nil {
		sc.Offset = *p.Offset
	}
	if p.Keep != nil {
		sc.Keep = *p.Keep
	}
	if p.MaxAge != nil {
		sc.MaxAge = *p.MaxAge
	}
	if p.SnapshotSpaceBytes != nil {
		sc.SnapshotSpaceBytes = *p.SnapshotSpaceBytes
	}
	if p.Enabled != nil {
		sc.Enabled = *p.Enabled
	}
	switch {
	case sc.Interval < domain.MinDriveSnapshotInterval:
		return fmt.Errorf("interval must be at least %s: %w", domain.MinDriveSnapshotInterval, domain.ErrValidation)
	case sc.Interval%time.Second != 0 || sc.Offset%time.Second != 0 || sc.MaxAge%time.Second != 0:
		return fmt.Errorf("interval, offset and max_age must be whole seconds: %w", domain.ErrValidation)
	case sc.Offset < 0 || sc.Offset >= sc.Interval:
		return fmt.Errorf("offset must be at least 0 and less than the interval: %w", domain.ErrValidation)
	case sc.Keep < domain.MinDriveSnapshotKeep || sc.Keep > domain.MaxDriveSnapshotKeep:
		return fmt.Errorf("keep must be %d to %d: %w", domain.MinDriveSnapshotKeep, domain.MaxDriveSnapshotKeep, domain.ErrValidation)
	case sc.MaxAge < 0:
		return fmt.Errorf("max_age must not be negative: %w", domain.ErrValidation)
	}
	return nil
}

// authorizeScheduleChange checks that the caller holds drive:snapshot-admin
// for every drive sc's selector names.
func (s *VMService) authorizeScheduleChange(ctx context.Context, sc *domain.DriveSnapshotSchedule) error {
	p, pe := s.CallerPolicy(ctx)
	access := pe.DriveSnapshotAdminAccess(p)
	caps := []string{domain.CapDriveSnapshotAdmin}
	if sc.DriveID != "" {
		d, err := s.driveStore.GetDrive(ctx, sc.DriveID)
		if errors.Is(err, domain.ErrNotFound) {
			// The drive is gone; only an operator may still change it.
			if access.Operator() {
				return nil
			}
			return fmt.Errorf("schedule %q names a drive that no longer exists: %w", sc.Name, domain.ErrForbidden)
		}
		if err != nil {
			return err
		}
		if !access.Allows(d.Owner, d.Tags) {
			return errDriveOutOfScope(d, caps)
		}
		return nil
	}
	if !access.CoversDriveSelector(sc.Owner, sc.Tags, sc.AllDrives) {
		if sc.AllDrives {
			return fmt.Errorf("a schedule for every drive needs %s without a vm_scope: %w", domain.CapDriveSnapshotAdmin, domain.ErrForbidden)
		}
		return fmt.Errorf("schedule %q selects drives outside the vm_scope of your %s permission: %w",
			sc.Name, domain.CapDriveSnapshotAdmin, domain.ErrForbidden)
	}
	return nil
}

// scheduleVisible reports whether a caller with read access may see sc.
func (s *VMService) scheduleVisible(sc *domain.DriveSnapshotSchedule, access domain.DriveAccess, drives map[string]*domain.Drive) bool {
	if sc.DriveID != "" {
		if d := drives[sc.DriveID]; d != nil {
			return access.Allows(d.Owner, d.Tags)
		}
		return access.Operator()
	}
	if access.TouchesDriveSelector(sc.Owner, sc.Tags, sc.AllDrives) {
		return true
	}
	// It covers a drive the caller may read.
	for _, d := range drives {
		if sc.Matches(d) && access.Allows(d.Owner, d.Tags) {
			return true
		}
	}
	return false
}

// CreateDriveSnapshotSchedule creates a snapshot schedule. It needs
// drive:snapshot-admin covering every drive the selector names. Interval and
// Keep are required; a schedule is enabled unless Enabled says otherwise.
func (s *VMService) CreateDriveSnapshotSchedule(ctx context.Context, p DriveSnapshotScheduleParams) (*domain.DriveSnapshotSchedule, error) {
	if err := s.driveSchedulesEnabled(); err != nil {
		return nil, err
	}
	if p.Name == nil {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if !p.setsSelector() {
		return nil, fmt.Errorf("a schedule needs a selector: drive, owner and/or tags, or all: %w", domain.ErrValidation)
	}
	now := s.snapshotNow()
	sc := &domain.DriveSnapshotSchedule{
		ID: nxid.New(), Enabled: true, CreatedBy: principalName(ctx), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.applyDriveSnapshotScheduleParams(ctx, sc, p); err != nil {
		return nil, err
	}
	if err := s.authorizeScheduleChange(ctx, sc); err != nil {
		return nil, err
	}
	if sc.DriveID != "" && s.driveStore != nil {
		unlockCustody := s.lockCustody(sc.DriveID)
		defer unlockCustody()
		d, err := s.driveStore.GetDrive(ctx, sc.DriveID)
		if err != nil {
			return nil, err
		}
		if err := refuseProtected(d, "schedule snapshots of"); err != nil {
			return nil, err
		}
	}
	if err := s.driveSchedules.CreateDriveSnapshotSchedule(ctx, sc); err != nil {
		return nil, err
	}
	log.Info("snapshot schedule created", "id", sc.ID, "name", sc.Name, "drive_id", sc.DriveID, "owner", sc.Owner,
		"tags", sc.Tags, "all", sc.AllDrives, "interval", sc.Interval, "offset", sc.Offset, "keep", sc.Keep,
		"max_age", sc.MaxAge, "snapshot_space_bytes", sc.SnapshotSpaceBytes, "enabled", sc.Enabled,
		"principal", sc.CreatedBy)
	return sc, nil
}

// resolveDriveSnapshotSchedule finds a schedule by ID or name.
func (s *VMService) resolveDriveSnapshotSchedule(ctx context.Context, ref string) (*domain.DriveSnapshotSchedule, error) {
	sc, err := s.driveSchedules.GetDriveSnapshotSchedule(ctx, ref)
	if errors.Is(err, domain.ErrNotFound) {
		return s.driveSchedules.GetDriveSnapshotScheduleByName(ctx, ref)
	}
	return sc, err
}

func (s *VMService) liveDrivesByID(ctx context.Context) (map[string]*domain.Drive, error) {
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*domain.Drive, len(drives))
	for _, d := range drives {
		out[d.ID] = d
	}
	return out, nil
}

// ListDriveSnapshotSchedules returns the schedules the caller may read (a
// drive:create, vm:launch or vm:exec scope reaching drives they may cover),
// by name.
func (s *VMService) ListDriveSnapshotSchedules(ctx context.Context) ([]*domain.DriveSnapshotSchedule, error) {
	if err := s.driveSchedulesEnabled(); err != nil {
		return nil, err
	}
	all, err := s.driveSchedules.ListDriveSnapshotSchedules(ctx)
	if err != nil {
		return nil, err
	}
	drives, err := s.liveDrivesByID(ctx)
	if err != nil {
		return nil, err
	}
	access := s.driveAccess(ctx, driveReadCaps...)
	out := []*domain.DriveSnapshotSchedule{}
	for _, sc := range all {
		if s.scheduleVisible(sc, access, drives) {
			out = append(out, sc)
		}
	}
	return out, nil
}

// GetDriveSnapshotSchedule returns a schedule, by ID or name, if the caller
// may read it.
func (s *VMService) GetDriveSnapshotSchedule(ctx context.Context, ref string) (*domain.DriveSnapshotSchedule, error) {
	if err := s.driveSchedulesEnabled(); err != nil {
		return nil, err
	}
	sc, err := s.resolveDriveSnapshotSchedule(ctx, ref)
	if err != nil {
		return nil, err
	}
	drives, err := s.liveDrivesByID(ctx)
	if err != nil {
		return nil, err
	}
	if !s.scheduleVisible(sc, s.driveAccess(ctx, driveReadCaps...), drives) {
		return nil, fmt.Errorf("snapshot schedule %q is outside the vm_scope of your %s permission: %w",
			sc.Name, strings.Join(driveReadCaps, " or "), domain.ErrForbidden)
	}
	return sc, nil
}

// UpdateDriveSnapshotSchedule changes a schedule's settings, also to pause
// or resume it (Enabled). It needs drive:snapshot-admin covering the drives
// of both the old and the new selector.
func (s *VMService) UpdateDriveSnapshotSchedule(ctx context.Context, ref string, p DriveSnapshotScheduleParams) (*domain.DriveSnapshotSchedule, error) {
	if err := s.driveSchedulesEnabled(); err != nil {
		return nil, err
	}
	old, err := s.resolveDriveSnapshotSchedule(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeScheduleChange(ctx, old); err != nil {
		return nil, err
	}
	sc := *old
	sc.Tags = slices.Clone(old.Tags)
	if err := s.applyDriveSnapshotScheduleParams(ctx, &sc, p); err != nil {
		return nil, err
	}
	if err := s.authorizeScheduleChange(ctx, &sc); err != nil {
		return nil, err
	}
	sc.UpdatedAt = s.snapshotNow()
	if err := s.driveSchedules.UpdateDriveSnapshotSchedule(ctx, &sc); err != nil {
		return nil, err
	}
	log.Info("snapshot schedule changed", "id", sc.ID, "name", sc.Name, "drive_id", sc.DriveID, "owner", sc.Owner,
		"tags", sc.Tags, "all", sc.AllDrives, "interval", sc.Interval, "offset", sc.Offset, "keep", sc.Keep,
		"max_age", sc.MaxAge, "snapshot_space_bytes", sc.SnapshotSpaceBytes, "enabled", sc.Enabled,
		"principal", principalName(ctx))
	return &sc, nil
}

// DeleteDriveSnapshotSchedule deletes a schedule. Its snapshots are kept as
// manual snapshots unless deleteSnapshots is set, in which case they are
// deleted (tombstone reason schedule-deleted). It needs drive:snapshot-admin
// covering every drive the selector names.
func (s *VMService) DeleteDriveSnapshotSchedule(ctx context.Context, ref string, deleteSnapshots bool) error {
	if err := s.driveSchedulesEnabled(); err != nil {
		return err
	}
	sc, err := s.resolveDriveSnapshotSchedule(ctx, ref)
	if err != nil {
		return err
	}
	if err := s.authorizeScheduleChange(ctx, sc); err != nil {
		return err
	}
	s.scheduler.mu.Lock()
	defer s.scheduler.mu.Unlock()
	by := principalName(ctx)
	deleted := 0
	if deleteSnapshots {
		snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{ScheduleID: sc.ID})
		if err != nil {
			return err
		}
		for _, snap := range snaps {
			if err := s.checkLocalNode("drive snapshot "+snap.ID, snap.NodeID); err != nil {
				return err
			}
		}
		for _, snap := range snaps {
			if err := s.removeDriveSnapshot(ctx, snap, by, domain.DriveSnapshotDeletedBySchedule); err != nil {
				return err
			}
			deleted++
		}
	} else if err := s.driveSchedules.KeepDriveSnapshotsAsManual(ctx, sc.ID); err != nil {
		return err
	}
	if err := s.driveSchedules.DeleteDriveSnapshotSchedule(ctx, sc.ID); err != nil {
		return err
	}
	log.Info("snapshot schedule deleted", "id", sc.ID, "name", sc.Name, "delete_snapshots", deleteSnapshots,
		"snapshots_deleted", deleted, "principal", by)
	return nil
}

// removeDriveSnapshot deletes a snapshot's data and tombstones its record.
func (s *VMService) removeDriveSnapshot(ctx context.Context, snap *domain.DriveSnapshot, by string, reason domain.DriveSnapshotDeleteReason) error {
	// The data first: deleting a missing snapshot is no error, so a retry
	// after a failed tombstone completes.
	if err := s.storage.DeleteDriveSnapshot(ctx, snap.DriveID, snap.ID); err != nil {
		return fmt.Errorf("delete drive snapshot %s: %w", snap.ID, err)
	}
	if err := s.driveSnapshots.TombstoneDriveSnapshot(ctx, snap.ID, s.snapshotNow(), by, reason); err != nil {
		return fmt.Errorf("record drive snapshot %s deleted: %w", snap.ID, err)
	}
	log.Info("drive snapshot deleted", "id", snap.ID, "drive", snap.DriveName, "drive_id", snap.DriveID,
		"name", snap.Name, "kind", snap.Kind, "schedule_id", snap.ScheduleID, "reason", reason, "principal", by)
	return nil
}

// maxDriveScheduleNameLen is the longest schedule name whose snapshot names
// (<schedule>-<UTC timestamp>) still pass nxid.ValidateName's 24 characters.
const maxDriveScheduleNameLen = 24 - 1 - len(driveSnapshotTimeFormat)

// scheduledSnapshotName is the name of the snapshot schedule name takes at t.
func scheduledSnapshotName(name string, t time.Time) string {
	return name + "-" + t.UTC().Format(driveSnapshotTimeFormat)
}

// enabledSchedules returns the enabled schedules matching drive d, by name.
func (s *VMService) enabledSchedules(ctx context.Context, d *domain.Drive) ([]*domain.DriveSnapshotSchedule, error) {
	if s.driveSchedules == nil {
		return nil, nil
	}
	all, err := s.driveSchedules.ListDriveSnapshotSchedules(ctx)
	if err != nil {
		return nil, fmt.Errorf("list snapshot schedules: %w", err)
	}
	var out []*domain.DriveSnapshotSchedule
	for _, sc := range all {
		if sc.Enabled && sc.Matches(d) {
			out = append(out, sc)
		}
	}
	return out, nil
}

// driveScheduled reports whether an enabled snapshot schedule matches drive
// d. When the schedules can't be read it answers yes, so a deletion takes
// its pre-delete snapshot rather than risk losing the drive's last copy.
func (s *VMService) driveScheduled(ctx context.Context, d *domain.Drive) bool {
	scheds, err := s.enabledSchedules(ctx, d)
	if err != nil {
		log.Warn("drive snapshot: can't read schedules; assuming the drive is scheduled", "drive", d.Name, "err", err)
		return true
	}
	return len(scheds) > 0
}

// isLocalNode reports whether something recorded on nodeID lives here.
// Records made before the node had an ID carry none and count as local.
func (s *VMService) isLocalNode(nodeID string) bool {
	self := s.nodeID()
	return nodeID == "" || self == "" || nodeID == self
}

// StartDriveSnapshotSchedules runs the scheduler pass now, which takes one
// catch-up snapshot for each schedule that missed run times while the daemon
// was down, and then every driveSnapshotSchedulerTick until ctx ends.
func (s *VMService) StartDriveSnapshotSchedules(ctx context.Context) {
	if s.driveSchedulesEnabled() != nil {
		return
	}
	go func() {
		s.RunDriveSnapshotSchedules(ctx, s.snapshotNow())
		ticker := time.NewTicker(driveSnapshotSchedulerTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunDriveSnapshotSchedules(ctx, s.snapshotNow())
			}
		}
	}()
}

// DriveSchedulerPass reports what one scheduler pass did.
type DriveSchedulerPass struct {
	Runs    int // schedules run
	Taken   int // snapshots taken
	Skipped int // drives skipped (cold)
	Failed  int // snapshots that failed
	Expired int // snapshots removed by retention
}

// RunDriveSnapshotSchedules is one scheduler pass at now, on this node: it
// runs every enabled schedule that is due, then applies retention (each
// schedule's keep and max_age, and the snapshots' own expiry), and removes
// old tombstones. Only the daemon calls it.
func (s *VMService) RunDriveSnapshotSchedules(ctx context.Context, now time.Time) DriveSchedulerPass {
	var pass DriveSchedulerPass
	if s.driveSchedulesEnabled() != nil {
		return pass
	}
	ctx = asDaemon(ctx)
	now = now.UTC()
	s.scheduler.mu.Lock()
	defer s.scheduler.mu.Unlock()

	scheds, err := s.driveSchedules.ListDriveSnapshotSchedules(ctx)
	if err != nil {
		log.Warn("snapshot scheduler: list schedules", "err", err)
		return pass
	}
	var local []*domain.Drive
	if drives, err := s.driveStore.ListDrives(ctx); err != nil {
		log.Warn("snapshot scheduler: list drives", "err", err)
	} else {
		for _, d := range drives {
			if s.isLocalNode(d.NodeID) {
				local = append(local, d)
			}
		}
		slices.SortFunc(local, func(a, b *domain.Drive) int { return strings.Compare(a.Name, b.Name) })
		for _, sc := range scheds {
			if ctx.Err() != nil {
				return pass
			}
			if sc.Due(now) {
				s.runDriveSnapshotSchedule(ctx, sc, local, now, &pass)
			}
		}
	}
	for _, sc := range scheds {
		if ctx.Err() != nil {
			return pass
		}
		pass.Expired += s.applyScheduleRetention(ctx, sc, now)
	}
	pass.Expired += s.expireDueSnapshots(ctx, now)
	if _, err := s.PurgeDriveSnapshotTombstones(ctx); err != nil {
		log.Warn("snapshot scheduler: remove old tombstones", "err", err)
	}
	return pass
}

// runDriveSnapshotSchedule takes sc's snapshots of the local drives it
// matches and records the run. A cold drive is skipped (it can't change while
// cold, and a scheduled run doesn't stage it back). A failure is retried at
// the next run time.
func (s *VMService) runDriveSnapshotSchedule(ctx context.Context, sc *domain.DriveSnapshotSchedule, drives []*domain.Drive, now time.Time, pass *DriveSchedulerPass) {
	pass.Runs++
	name := scheduledSnapshotName(sc.Name, now)
	var problems []string
	for _, d := range drives {
		if !sc.Matches(d) {
			continue
		}
		outcome, err := s.takeScheduledSnapshot(ctx, sc, d.ID, name)
		switch {
		case err != nil:
			pass.Failed++
			problems = append(problems, fmt.Sprintf("drive %s: %v", d.Name, err))
			log.Warn("snapshot schedule run failed", "schedule", sc.Name, "drive", d.Name, "err", err, "principal", daemonPrincipal)
		case outcome != "":
			pass.Skipped++
			problems = append(problems, fmt.Sprintf("drive %s: %s", d.Name, outcome))
			log.Info("snapshot schedule run", "schedule", sc.Name, "drive", d.Name, "result", outcome, "principal", daemonPrincipal)
		default:
			pass.Taken++
		}
	}
	lastErr := strings.Join(problems, "; ")
	if err := s.driveSchedules.RecordDriveSnapshotScheduleRun(ctx, sc.ID, now, lastErr); err != nil {
		log.Warn("snapshot scheduler: record run", "schedule", sc.Name, "err", err)
	}
}

// skippedCold is the outcome of a scheduled run on a cold drive (rule 11).
const skippedCold = "skipped: cold"

// takeScheduledSnapshot takes sc's snapshot of drive id under the drive's
// tier lock. It returns skippedCold for a drive that is not hot, and nothing
// for a drive deleted meanwhile.
func (s *VMService) takeScheduledSnapshot(ctx context.Context, sc *domain.DriveSnapshotSchedule, id, name string) (string, error) {
	unlock, err := s.lockDriveTier(ctx, id)
	if err != nil {
		return "", err
	}
	defer unlock()
	d, err := s.driveStore.GetDrive(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !sc.Matches(d) {
		return "", nil
	}
	if d.EffectiveTier() != domain.DriveTierHot {
		return skippedCold, nil
	}
	_, err = s.takeDriveSnapshot(ctx, d, name, domain.DriveSnapshotScheduled, sc.ID, nil)
	return "", err
}

// applyScheduleRetention expires sc's scheduled snapshots on this node
// beyond each drive's newest Keep, and those older than MaxAge except each
// drive's newest. Snapshots of deleted drives are included. Other kinds
// (manual, pre-rollback, pre-offload, pre-delete) never count.
func (s *VMService) applyScheduleRetention(ctx context.Context, sc *domain.DriveSnapshotSchedule, now time.Time) int {
	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{ScheduleID: sc.ID})
	if err != nil {
		log.Warn("snapshot scheduler: list snapshots of schedule", "schedule", sc.Name, "err", err)
		return 0
	}
	seen := map[string]int{} // drive ID -> newer snapshots of it so far
	expired := 0
	for _, snap := range snaps { // newest first
		if snap.Kind != domain.DriveSnapshotScheduled || !s.isLocalNode(snap.NodeID) {
			continue
		}
		rank := seen[snap.DriveID]
		seen[snap.DriveID] = rank + 1
		why := ""
		switch {
		case rank >= sc.Keep:
			why = fmt.Sprintf("keep %d", sc.Keep)
		case sc.MaxAge > 0 && rank > 0 && now.Sub(snap.CreatedAt) > sc.MaxAge:
			why = fmt.Sprintf("max_age %s", sc.MaxAge)
		default:
			continue
		}
		if err := s.expireDriveSnapshot(ctx, snap, "schedule "+sc.Name+": "+why); err != nil {
			log.Warn("snapshot scheduler: expire snapshot", "id", snap.ID, "drive", snap.DriveName, "err", err)
			continue
		}
		expired++
	}
	return expired
}

// expireDueSnapshots removes the snapshots on this node whose own expiry has
// passed. pre-delete snapshots never expire: only drive:snapshot-admin
// removes them.
func (s *VMService) expireDueSnapshots(ctx context.Context, now time.Time) int {
	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{})
	if err != nil {
		log.Warn("snapshot scheduler: list snapshots", "err", err)
		return 0
	}
	expired := 0
	for _, snap := range snaps {
		if snap.ExpiresAt == nil || snap.ExpiresAt.After(now) || snap.Kind == domain.DriveSnapshotPreDelete ||
			!s.isLocalNode(snap.NodeID) {
			continue
		}
		if err := s.expireDriveSnapshot(ctx, snap, "expires_at "+snap.ExpiresAt.Format(time.RFC3339)); err != nil {
			log.Warn("snapshot scheduler: expire snapshot", "id", snap.ID, "drive", snap.DriveName, "err", err)
			continue
		}
		expired++
	}
	return expired
}

func (s *VMService) expireDriveSnapshot(ctx context.Context, snap *domain.DriveSnapshot, why string) error {
	log.Info("drive snapshot expired", "id", snap.ID, "drive", snap.DriveName, "name", snap.Name, "why", why,
		"principal", daemonPrincipal)
	return s.removeDriveSnapshot(ctx, snap, daemonPrincipal, domain.DriveSnapshotDeletedByRetention)
}

// preOffloadSnapshotLocked takes a pre-offload snapshot of hot drive d,
// about to be offloaded, under the first enabled schedule (by name) that
// matches it, if the drive may have been written since its newest snapshot
// (rule 11). The caller holds the drive's tier lock. A failure must stop the
// offload.
func (s *VMService) preOffloadSnapshotLocked(ctx context.Context, d *domain.Drive) error {
	if s.driveSnapshots == nil || s.driveSchedules == nil {
		return nil
	}
	scheds, err := s.enabledSchedules(ctx, d)
	if err != nil {
		return err
	}
	if len(scheds) == 0 {
		return nil
	}
	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{DriveID: d.ID})
	if err != nil {
		return fmt.Errorf("list snapshots of drive %q: %w", d.Name, err)
	}
	if len(snaps) > 0 && !s.driveWrittenSince(ctx, d, snaps[0].CreatedAt) {
		return nil
	}
	name := "pre-offload-" + s.snapshotNow().Format(driveSnapshotTimeFormat)
	if _, err := s.takeDriveSnapshot(asDaemon(ctx), d, name, domain.DriveSnapshotPreOffload, scheds[0].ID, nil); err != nil {
		return fmt.Errorf("take the pre-offload snapshot of drive %q: %w", d.Name, err)
	}
	return nil
}

// driveWrittenSince reports whether drive d may have been written after t.
// Nexus doesn't track writes, so it errs towards yes: a drive counts as
// written when it was last used (attached to a VM that stopped, or used by
// Nexus itself) after t, or when the daemon started after t and so can't
// know.
func (s *VMService) driveWrittenSince(ctx context.Context, d *domain.Drive, t time.Time) bool {
	if d.CreatedAt.After(t) {
		return true
	}
	if s.tiering != nil {
		if s.tiering.started.After(t) {
			return true
		}
		s.tiering.usedMu.Lock()
		used := s.tiering.lastUsed[d.ID]
		s.tiering.usedMu.Unlock()
		if used.After(t) {
			return true
		}
	}
	for _, a := range d.Attachments {
		if a.ReadOnly {
			continue
		}
		vm, err := s.store.Get(ctx, a.VMID)
		if err != nil {
			return true
		}
		if vm.StoppedAt == nil || vm.StoppedAt.After(t) {
			return true
		}
	}
	return false
}
