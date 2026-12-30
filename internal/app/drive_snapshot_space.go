// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Snapshot space: each drive with snapshots has a level-1 qgroup holding the
// drive and all of its snapshots, limited to the drive's size plus its
// snapshot space. When it is full, writes to the drive fail; no snapshot is
// ever deleted to make room. The owner's storage quota counts the snapshot
// space as declared bytes. See docs/drive-snapshots-design.md, rule 9.

// DriveSnapshotSpaceStatus is the last measurement of one drive's snapshot
// group.
type DriveSnapshotSpaceStatus struct {
	DriveID string
	Drive   string
	Owner   string
	NodeID  string
	// UsedBytes is the group's exclusive bytes: the drive and its
	// snapshots, with what they share counted once.
	UsedBytes uint64
	// LimitBytes is the drive's size plus its snapshot space.
	LimitBytes uint64
	// Full reports that writes to the drive fail for want of snapshot space.
	Full       bool
	MeasuredAt time.Time
}

// Ratio is UsedBytes over LimitBytes.
func (st DriveSnapshotSpaceStatus) Ratio() float64 {
	if st.LimitBytes == 0 {
		return 0
	}
	return float64(st.UsedBytes) / float64(st.LimitBytes)
}

// snapshotSpaceFull reports whether a group using used of limit bytes is
// full: within 1% of its limit, where btrfs's own reservations already
// refuse writes.
func snapshotSpaceFull(used, limit uint64) bool {
	return limit > 0 && used >= limit-limit/100
}

// driveSnapshotSpaceState holds the last measurement of every local drive's
// snapshot group.
type driveSnapshotSpaceState struct {
	mu      sync.Mutex
	byDrive map[string]DriveSnapshotSpaceStatus
}

func (st *driveSnapshotSpaceState) get(driveID string) (DriveSnapshotSpaceStatus, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	v, ok := st.byDrive[driveID]
	return v, ok
}

// snapshotSpaceStorage returns the storage backend's snapshot space support,
// if it has any.
func (s *VMService) snapshotSpaceStorage() (domain.DriveSnapshotSpace, bool) {
	if s.storage == nil {
		return nil, false
	}
	sp, ok := s.storage.(domain.DriveSnapshotSpace)
	return sp, ok
}

// scheduleSnapshotSpace returns the largest snapshot space of the enabled
// schedules that match drive d (a schedule's 0 counting as the drive's
// size), and whether any does. When the schedules can't be read it answers
// no, so the drive's own setting applies until the next measurement pass.
func (s *VMService) scheduleSnapshotSpace(ctx context.Context, d *domain.Drive) (uint64, bool) {
	scheds, err := s.enabledSchedules(ctx, d)
	if err != nil {
		log.Warn("drive snapshot space: can't read schedules", "drive", d.Name, "err", err)
		return 0, false
	}
	if len(scheds) == 0 {
		return 0, false
	}
	var largest uint64
	for _, sc := range scheds {
		b := sc.SnapshotSpaceBytes
		if b == 0 {
			b = d.SizeBytes
		}
		largest = max(largest, b)
	}
	return largest, true
}

// driveSnapshotSpace returns drive d's effective snapshot space: the largest
// of the matching schedules', else the drive's own setting, else its size.
func (s *VMService) driveSnapshotSpace(ctx context.Context, d *domain.Drive) uint64 {
	if b, ok := s.scheduleSnapshotSpace(ctx, d); ok {
		if b == 0 {
			return d.SizeBytes
		}
		return b
	}
	if d.SnapshotSpaceBytes > 0 {
		return d.SnapshotSpaceBytes
	}
	return d.SizeBytes
}

// snapshotGroupLimit is the limit of drive d's snapshot group: its size plus
// its snapshot space.
func (s *VMService) snapshotGroupLimit(ctx context.Context, d *domain.Drive) uint64 {
	limit := d.SizeBytes + s.driveSnapshotSpace(ctx, d)
	if limit < d.SizeBytes { // overflow; sizes are bounded by maxSizeBytes
		return ^uint64(0)
	}
	return limit
}

// joinSnapshotGroup makes sure hot drive d's volume is in its snapshot group,
// with the current limit, and records the group on the drive. Putting an
// existing volume in rescans the filesystem's quota numbers once. Anything
// that replaces the drive's volume (rollback) calls it again afterwards.
func (s *VMService) joinSnapshotGroup(ctx context.Context, d *domain.Drive) error {
	sp, ok := s.snapshotSpaceStorage()
	if !ok {
		return nil
	}
	q, err := sp.EnsureSnapshotGroup(ctx, d.Name, d.ID, s.snapshotGroupLimit(ctx, d))
	if err != nil {
		return err
	}
	if q != "" && q != d.SnapshotQgroup {
		if err := s.driveSnapshots.SetDriveSnapshotQgroup(ctx, d.ID, q); err != nil {
			return fmt.Errorf("record snapshot group of drive %q: %w", d.Name, err)
		}
		d.SnapshotQgroup = q
	}
	return nil
}

// DetachUnusedSnapshotGroups takes every local drive without snapshots out
// of its snapshot group (older versions put drives in at creation), and
// clears its recorded group, so the drive starts ungrouped: its CoW clones
// then keep the quota numbers consistent, and its first snapshot joins a
// fresh group. It is the startup pass: a drive it can't detach (for example
// while a transient clone still sits in its group) is logged and recorded,
// and RetryFailedSnapshotGroupDetaches retries only those drives. It is
// idempotent and returns how many drives it handled.
func (s *VMService) DetachUnusedSnapshotGroups(ctx context.Context) (int, error) {
	if s.storage == nil || s.driveStore == nil || s.driveSnapshots == nil {
		return 0, nil
	}
	det, ok := s.storage.(domain.SnapshotGroupDetacher)
	if !ok {
		return 0, nil
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return 0, fmt.Errorf("list drives: %w", err)
	}
	n := 0
	for _, d := range drives {
		if s.checkLocalNode("", d.NodeID) != nil {
			continue
		}
		switch s.detachUnusedSnapshotGroup(ctx, det, d) {
		case detachDone:
			s.setDetachRetry(d.ID, false)
			n++
		case detachFailed:
			s.setDetachRetry(d.ID, true)
		default:
			s.setDetachRetry(d.ID, false)
		}
	}
	return n, nil
}

// RetryFailedSnapshotGroupDetaches retries the detach for the drives the
// startup pass failed on, and only those: a drive whose snapshots were
// created and deleted at runtime is never detached here, since taking a
// volume out of its group flips the filesystem's quota numbers inconsistent.
// A drive leaves the retry set once detached, once it has a snapshot, or
// once it is gone, no longer local or no longer hot. It returns how many
// drives it detached and how many are left to retry.
func (s *VMService) RetryFailedSnapshotGroupDetaches(ctx context.Context) (detached, left int) {
	det, ok := s.storage.(domain.SnapshotGroupDetacher)
	if !ok || s.driveStore == nil || s.driveSnapshots == nil {
		return 0, 0
	}
	for _, id := range s.detachRetryIDs() {
		d, err := s.driveStore.GetDrive(ctx, id)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				s.setDetachRetry(id, false)
			}
			continue
		}
		if s.checkLocalNode("", d.NodeID) != nil {
			s.setDetachRetry(id, false)
			continue
		}
		switch s.detachUnusedSnapshotGroup(ctx, det, d) {
		case detachDone:
			log.Info("drive snapshot space: took a drive without snapshots out of its snapshot group on retry", "drive", d.Name)
			s.setDetachRetry(id, false)
			detached++
		case detachFailed:
		default:
			s.setDetachRetry(id, false)
		}
	}
	return detached, len(s.detachRetryIDs())
}

func (s *VMService) setDetachRetry(id string, retry bool) {
	s.detachRetryMu.Lock()
	defer s.detachRetryMu.Unlock()
	if !retry {
		delete(s.detachRetry, id)
		return
	}
	if s.detachRetry == nil {
		s.detachRetry = map[string]struct{}{}
	}
	s.detachRetry[id] = struct{}{}
}

func (s *VMService) detachRetryIDs() []string {
	s.detachRetryMu.Lock()
	defer s.detachRetryMu.Unlock()
	ids := make([]string, 0, len(s.detachRetry))
	for id := range s.detachRetry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

type detachOutcome int

const (
	detachSkipped detachOutcome = iota // has snapshots, or nothing to detach
	detachDone
	detachFailed // transient: worth retrying
)

// detachUnusedSnapshotGroup detaches drive d when it has no snapshots,
// holding its custody lock so no first snapshot starts meanwhile.
func (s *VMService) detachUnusedSnapshotGroup(ctx context.Context, det domain.SnapshotGroupDetacher, d *domain.Drive) detachOutcome {
	unlock := s.lockCustody(d.ID)
	defer unlock()
	n, err := s.driveSnapshots.CountDriveSnapshots(ctx, d.ID)
	if err != nil {
		log.Warn("drive snapshot space: count snapshots of a drive", "drive", d.Name, "err", err)
		return detachFailed
	}
	if n > 0 {
		return detachSkipped
	}
	if d.Tier != "" && d.Tier != domain.DriveTierHot {
		return detachSkipped // no hot volume to detach
	}
	if err := det.DetachSnapshotGroup(ctx, d.Name, d.ID); err != nil {
		log.Warn("drive snapshot space: take a drive without snapshots out of its snapshot group (will retry)", "drive", d.Name, "err", err)
		return detachFailed
	}
	if d.SnapshotQgroup != "" {
		if err := s.driveSnapshots.SetDriveSnapshotQgroup(ctx, d.ID, ""); err != nil {
			log.Warn("drive snapshot space: clear the recorded snapshot group (will retry)", "drive", d.Name, "err", err)
			return detachFailed
		}
		d.SnapshotQgroup = ""
	}
	return detachDone
}

// reserveFirstSnapshotSpace charges drive d's snapshot space to its owner
// when a caller takes the drive's first snapshot: from then on the space
// counts as declared storage. A policy-bound caller must have room for it
// within its storage quota. The reservation covers the time until the
// snapshot record exists; release it after.
func (s *VMService) reserveFirstSnapshotSpace(ctx context.Context, d *domain.Drive) (*quotaReservation, error) {
	n, err := s.driveSnapshots.CountDriveSnapshots(ctx, d.ID)
	if err != nil {
		return nil, fmt.Errorf("count snapshots of drive %q: %w", d.Name, err)
	}
	if n > 0 {
		return nil, nil // already charged
	}
	space := s.driveSnapshotSpace(ctx, d)
	var admit func() error
	if p, remote, pe := s.policyCaller(ctx); remote && pe.Bound() {
		admit = func() error {
			if err := s.enforceStorageQuota(ctx, pe, p, d.Owner, int64(space)); err != nil {
				return fmt.Errorf("the first snapshot of drive %q adds %d bytes of snapshot space: %w", d.Name, space, err)
			}
			return nil
		}
	}
	return s.reserveQuota(strings.TrimSpace(d.Owner), quotaUsage{storage: int64(space)}, admit)
}

// snapshotSpaceBytesForOwner is the snapshot space owner is charged for: the
// effective snapshot space of each of its drives that has live snapshots,
// and of each deleted drive of its whose snapshots remain. A deleted drive's
// snapshot space is its recorded size (the default).
func (s *VMService) snapshotSpaceBytesForOwner(ctx context.Context, owner string, drives []*domain.Drive) (int64, error) {
	if s.driveSnapshots == nil {
		return 0, nil
	}
	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{})
	if err != nil {
		return 0, fmt.Errorf("list drive snapshots for storage quota check: %w", err)
	}
	live := make(map[string]*domain.Drive, len(drives))
	for _, d := range drives {
		live[d.ID] = d
	}
	var total int64
	seen := make(map[string]bool)
	for _, snap := range snaps { // newest first
		if seen[snap.DriveID] {
			continue
		}
		seen[snap.DriveID] = true
		if d := live[snap.DriveID]; d != nil {
			if strings.TrimSpace(d.Owner) == owner {
				total += int64(s.driveSnapshotSpace(ctx, d))
			}
			continue
		}
		if strings.TrimSpace(snap.Owner) == owner {
			total += int64(snap.SizeBytes)
		}
	}
	return total, nil
}

// SetDriveSnapshotSpace sets how much a drive's snapshots may hold beyond its
// size; 0 means the drive's size. Schedules matching the drive take
// precedence. It needs drive:snapshot-admin for the drive, and applies even if
// it puts the owner over its storage quota (the admin's decision). A drive
// that already has a snapshot group gets the new limit at once.
func (s *VMService) SetDriveSnapshotSpace(ctx context.Context, ref string, bytes uint64) (*domain.Drive, error) {
	if err := s.driveSnapshotsEnabled(); err != nil {
		return nil, err
	}
	if err := checkSize("snapshot space", bytes); err != nil {
		return nil, err
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, d.ID, false); err != nil {
		return nil, err
	}
	p, pe := s.CallerPolicy(ctx)
	if !pe.DriveSnapshotAdminAccess(p).Allows(d.Owner, d.Tags) {
		return nil, errDriveOutOfScope(d, []string{domain.CapDriveSnapshotAdmin})
	}
	if err := s.checkLocalNode("drive "+d.Name, d.NodeID); err != nil {
		return nil, err
	}
	from := d.SnapshotSpaceBytes
	if err := s.driveSnapshots.SetDriveSnapshotSpace(ctx, d.ID, bytes); err != nil {
		return nil, err
	}
	d.SnapshotSpaceBytes = bytes
	log.Info("drive snapshot space changed", "drive", d.Name, "drive_id", d.ID, "from", from, "to", bytes,
		"effective", s.driveSnapshotSpace(ctx, d), "principal", principalName(ctx))
	if sp, ok := s.snapshotSpaceStorage(); ok && d.SnapshotQgroup != "" {
		if err := sp.LimitSnapshotGroup(ctx, d.SnapshotQgroup, s.snapshotGroupLimit(ctx, d)); err != nil {
			return nil, fmt.Errorf("snapshot space of drive %q is saved, but its limit isn't applied yet (the next snapshot space pass retries): %w", d.Name, err)
		}
	}
	s.AnnotateDriveSnapshots(ctx, d)
	return d, nil
}

// AnnotateDriveSnapshots fills in each drive's snapshot summary for
// responses: how many live snapshots it has, its effective snapshot space,
// and whether that space is full.
func (s *VMService) AnnotateDriveSnapshots(ctx context.Context, drives ...*domain.Drive) {
	if s.driveSnapshots == nil || len(drives) == 0 {
		return
	}
	counts := make(map[string]int)
	if len(drives) == 1 {
		n, err := s.driveSnapshots.CountDriveSnapshots(ctx, drives[0].ID)
		if err != nil {
			log.Debug("drive snapshot summary", "drive", drives[0].Name, "err", err)
			return
		}
		counts[drives[0].ID] = n
	} else {
		snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{})
		if err != nil {
			log.Debug("drive snapshot summary", "err", err)
			return
		}
		for _, snap := range snaps {
			counts[snap.DriveID]++
		}
	}
	for _, d := range drives {
		st, _ := s.snapSpace.get(d.ID)
		d.Snapshots = &domain.DriveSnapshotSummary{
			Count:      counts[d.ID],
			SpaceBytes: s.driveSnapshotSpace(ctx, d),
			Full:       st.Full,
		}
	}
}

// DriveSnapshotSpaceStatuses returns the last measurement of every local
// drive's snapshot group, by drive name.
func (s *VMService) DriveSnapshotSpaceStatuses() []DriveSnapshotSpaceStatus {
	s.snapSpace.mu.Lock()
	out := make([]DriveSnapshotSpaceStatus, 0, len(s.snapSpace.byDrive))
	for _, st := range s.snapSpace.byDrive {
		out = append(out, st)
	}
	s.snapSpace.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Drive < out[j].Drive })
	return out
}

// RefreshDriveSnapshotSpace measures every local drive's snapshot group,
// applies a changed limit (a new snapshot space, or a schedule's), reports
// groups that fill up or free again, and refreshes each local snapshot's
// measured exclusive bytes. The daemon runs it periodically.
func (s *VMService) RefreshDriveSnapshotSpace(ctx context.Context) error {
	sp, ok := s.snapshotSpaceStorage()
	if !ok || s.driveSnapshots == nil || s.driveStore == nil {
		return nil
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return fmt.Errorf("list drives: %w", err)
	}
	now := s.snapshotNow()
	next := make(map[string]DriveSnapshotSpaceStatus)
	for _, d := range drives {
		if d.SnapshotQgroup == "" || s.checkLocalNode("", d.NodeID) != nil {
			continue
		}
		want := s.snapshotGroupLimit(ctx, d)
		u, err := sp.SnapshotUsage(ctx, d.SnapshotQgroup)
		if err != nil {
			log.Warn("drive snapshot space: read the snapshot group", "drive", d.Name, "qgroup", d.SnapshotQgroup, "err", err)
			continue
		}
		if u.LimitBytes != want {
			if err := sp.LimitSnapshotGroup(ctx, d.SnapshotQgroup, want); err != nil {
				log.Warn("drive snapshot space: apply the snapshot group limit", "drive", d.Name, "limit", want, "err", err)
			} else {
				log.Info("drive snapshot space: limit applied", "drive", d.Name, "from", u.LimitBytes, "to", want, "principal", "daemon")
			}
		}
		next[d.ID] = DriveSnapshotSpaceStatus{
			DriveID: d.ID, Drive: d.Name, Owner: d.Owner, NodeID: d.NodeID,
			UsedBytes: u.UsedBytes, LimitBytes: want, Full: snapshotSpaceFull(u.UsedBytes, want), MeasuredAt: now,
		}
	}

	s.snapSpace.mu.Lock()
	prev := s.snapSpace.byDrive
	s.snapSpace.byDrive = next
	s.snapSpace.mu.Unlock()
	for id, st := range next {
		was := prev[id].Full
		switch {
		case st.Full && !was:
			log.Warn("drive snapshot space full: writes to the drive fail until an admin raises its snapshot space or deletes snapshots",
				"drive", st.Drive, "drive_id", id, "owner", st.Owner, "used", st.UsedBytes, "limit", st.LimitBytes, "snapshot_space_full", true)
		case !st.Full && was:
			log.Info("drive snapshot space no longer full", "drive", st.Drive, "drive_id", id, "used", st.UsedBytes, "limit", st.LimitBytes)
		}
	}

	snaps, err := s.driveSnapshots.ListDriveSnapshots(ctx, domain.DriveSnapshotFilter{})
	if err != nil {
		return fmt.Errorf("list drive snapshots: %w", err)
	}
	for _, snap := range snaps {
		if s.checkLocalNode("", snap.NodeID) != nil {
			continue
		}
		n, err := sp.DriveSnapshotExclusiveBytes(ctx, snap.DriveID, snap.ID)
		if err != nil {
			log.Debug("drive snapshot space: measure snapshot", "snapshot", snap.ID, "err", err)
			continue
		}
		if n != snap.ExclusiveBytes {
			if err := s.driveSnapshots.UpdateDriveSnapshotExclusiveBytes(ctx, snap.ID, n); err != nil {
				log.Warn("drive snapshot space: record exclusive bytes", "snapshot", snap.ID, "err", err)
			}
		}
	}
	return nil
}

// detachRetryBackoff is how long after startup the drives the startup
// detach pass failed on are retried, before falling back to every tick.
var detachRetryBackoff = []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}

// StartDriveSnapshotSpace detaches drives without snapshots from their
// groups now, before returning (so it runs before the API listens and a
// clone made right after a restart can't race it), then runs
// RefreshDriveSnapshotSpace now and every interval until ctx ends, when the
// storage backend bounds snapshot space. Drives the startup detach failed
// on are retried after a short backoff and then on every tick.
func (s *VMService) StartDriveSnapshotSpace(ctx context.Context, interval time.Duration) {
	if _, ok := s.snapshotSpaceStorage(); !ok || s.driveSnapshots == nil || interval <= 0 {
		return
	}
	if _, err := s.DetachUnusedSnapshotGroups(ctx); err != nil {
		log.Warn("drive snapshot space: detach drives without snapshots from their groups", "err", err)
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var backoff <-chan time.Time
		step := 0
		next := func() {
			backoff = nil
			if len(s.detachRetryIDs()) > 0 && step < len(detachRetryBackoff) {
				backoff = time.After(detachRetryBackoff[step])
				step++
			}
		}
		next()
		for {
			if err := s.RefreshDriveSnapshotSpace(ctx); err != nil {
				log.Warn("drive snapshot space pass", "err", err)
			}
			for waiting := true; waiting; {
				select {
				case <-ctx.Done():
					return
				case <-backoff:
					s.RetryFailedSnapshotGroupDetaches(ctx)
					next()
				case <-ticker.C:
					s.RetryFailedSnapshotGroupDetaches(ctx)
					waiting = false
				}
			}
		}
	}()
}

// DriveSnapshotSpaceCheck is a health check that warns while any drive's
// snapshot space is full. It reads the service's last measurement.
type DriveSnapshotSpaceCheck struct {
	interval time.Duration
	mu       sync.Mutex
	src      func() []DriveSnapshotSpaceStatus
}

// NewDriveSnapshotSpaceCheck returns the check; SetSource binds it to the
// service once that exists.
func NewDriveSnapshotSpaceCheck(interval time.Duration) *DriveSnapshotSpaceCheck {
	return &DriveSnapshotSpaceCheck{interval: interval}
}

// SetSource sets where the check reads the measurements.
func (c *DriveSnapshotSpaceCheck) SetSource(src func() []DriveSnapshotSpaceStatus) {
	c.mu.Lock()
	c.src = src
	c.mu.Unlock()
}

func (c *DriveSnapshotSpaceCheck) Name() string            { return "drive-snapshot-space" }
func (c *DriveSnapshotSpaceCheck) Interval() time.Duration { return c.interval }

// Check reports degraded while any drive's snapshot space is full.
func (c *DriveSnapshotSpaceCheck) Check(context.Context) CheckResult {
	c.mu.Lock()
	src := c.src
	c.mu.Unlock()
	if src == nil {
		return CheckResult{Status: StatusHealthy, Message: "no drive snapshot space measured yet"}
	}
	var full []string
	for _, st := range src() {
		if st.Full {
			full = append(full, fmt.Sprintf("%s (%s of %s)", st.Drive, formatBytes(st.UsedBytes), formatBytes(st.LimitBytes)))
		}
	}
	if len(full) == 0 {
		return CheckResult{Status: StatusHealthy, Message: "no drive's snapshot space is full"}
	}
	return CheckResult{
		Status: StatusDegraded,
		Message: "snapshot_space_full: writes fail on " + strings.Join(full, ", ") +
			"; raise the drive's snapshot space or delete snapshots",
	}
}
