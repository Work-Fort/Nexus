// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Defaults for ColdDriveConfig fields left zero.
const (
	DefaultColdDriveCooldown     = 24 * time.Hour
	DefaultColdDriveScanInterval = 5 * time.Minute
	DefaultColdDriveConcurrency  = 1
)

// tierLockWait bounds how long the idle tierer waits for a VM or drive that
// something else is using; it skips the drive until the next scan instead.
const tierLockWait = 100 * time.Millisecond

// ColdDriveConfig configures automatic hot/cold drive tiering: drives whose
// VMs have been stopped (or that have been detached) for IdleCooldown are
// sent to the cold drive store and their hot volume removed; starting a VM,
// attaching, cloning, snapshotting or exporting stages them back first.
//
// Drives of a VM that was created but never started count as idle like
// those of a stopped VM, from the VM's creation (or the daemon's start).
type ColdDriveConfig struct {
	Enabled bool
	// NoOffload keeps the cold store for staging drives back but never
	// offloads idle drives: the mode to run in while draining the cold tier
	// before turning tiering off.
	NoOffload     bool
	Dir           string // cold store directory (informational; the store is passed separately)
	Compress      bool   // informational; the store compresses
	IdleCooldown  time.Duration
	ScanInterval  time.Duration
	MaxConcurrent int
}

func (c ColdDriveConfig) withDefaults() ColdDriveConfig {
	if c.IdleCooldown <= 0 {
		c.IdleCooldown = DefaultColdDriveCooldown
	}
	if c.ScanInterval <= 0 {
		c.ScanInterval = DefaultColdDriveScanInterval
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = DefaultColdDriveConcurrency
	}
	return c
}

// driveTiering is the VM service's tiering state.
type driveTiering struct {
	cfg     ColdDriveConfig
	cold    domain.ColdDriveStore
	started time.Time // drives count as used at daemon start

	locksMu sync.Mutex
	locks   map[string]*vmLock // per-drive transition locks

	usedMu    sync.Mutex
	lastUsed  map[string]time.Time // last time each drive was used since start
	oversized map[string]bool      // drives whose oversize refusal was logged
}

// WithColdDrives enables drive tiering with cold as the cold store; tiering
// also needs a storage backend (WithStorage). With cold set but cfg.Enabled
// false, tiering stays off but deleting a drive still removes any stream it
// has in cold, so a configured cold directory never keeps data of deleted
// drives.
func WithColdDrives(cfg ColdDriveConfig, cold domain.ColdDriveStore) func(*VMService) {
	return func(s *VMService) {
		if cold == nil {
			return
		}
		s.coldCleanup = cold
		if !cfg.Enabled {
			return
		}
		s.tiering = &driveTiering{
			cfg:       cfg.withDefaults(),
			cold:      cold,
			started:   time.Now().UTC(),
			locks:     make(map[string]*vmLock),
			lastUsed:  make(map[string]time.Time),
			oversized: make(map[string]bool),
		}
	}
}

// errOversized marks an offload refused because the drive outgrew its size.
var errOversized = errors.New("drive uses more than its size")

// Optional storage capabilities tiering uses.
type (
	// volumeSyncer commits the volume filesystem, so receives, renames and
	// deletes survive a power cut.
	volumeSyncer interface {
		SyncVolumes(ctx context.Context) error
	}
	// volumeUsager measures a volume the way ReceiveVolume checks maxBytes.
	volumeUsager interface {
		VolumeUsage(ctx context.Context, name string) (uint64, error)
	}
	// stagingCleaner removes leftovers of interrupted receives.
	stagingCleaner interface {
		RemoveStaleStaging(ctx context.Context) (int, error)
	}
	// volumeQuarantiner moves a volume aside intact, returning where to.
	volumeQuarantiner interface {
		QuarantineVolume(ctx context.Context, name string) (string, error)
	}
)

// quarantineVolume moves the drive's hot volume aside, intact, instead of
// deleting it: recovery uses it wherever it would otherwise destroy a volume
// that might hold the newest data (for example when the database lost a
// recent tier change). It logs loudly with the new path.
func (s *VMService) quarantineVolume(ctx context.Context, d *domain.Drive, why string) error {
	var (
		path string
		err  error
	)
	if q, ok := s.storage.(volumeQuarantiner); ok {
		path, err = q.QuarantineVolume(ctx, d.Name)
	} else {
		src := s.storage.VolumePath(d.Name)
		dst := filepath.Join(filepath.Dir(src), ".quarantine-"+d.Name+"-"+s.tierNow().Format("20060102T150405.000000000Z"))
		if err = os.Rename(src, dst); err == nil {
			path = dst
			err = syncFilesystemOf(filepath.Dir(src))
		}
	}
	if err != nil && path == "" {
		return fmt.Errorf("quarantine volume of drive %q: %w", d.Name, err)
	}
	if err != nil {
		log.Warn("tiering recovery: sync after quarantining volume", "drive", d.Name, "err", err)
	}
	log.Error("tiering recovery: QUARANTINED a hot volume instead of deleting it; inspect it and remove it by hand "+
		"once you are sure it holds nothing newer than the drive's current data",
		"drive", d.Name, "drive_id", d.ID, "path", path, "reason", why)
	return nil
}

// syncVolumes commits the volume filesystem: through the backend when it
// can, else with syncfs on the directory holding the volume.
func (s *VMService) syncVolumes(ctx context.Context, name string) error {
	if vs, ok := s.storage.(volumeSyncer); ok {
		return vs.SyncVolumes(ctx)
	}
	return syncFilesystemOf(filepath.Dir(s.storage.VolumePath(name)))
}

// tieringOn reports whether drive tiering is active.
func (s *VMService) tieringOn() bool {
	return s.tiering != nil && s.storage != nil && s.driveStore != nil
}

func (s *VMService) tierNow() time.Time { return s.clock.now().UTC() }

// lockDrive takes the drive's tier-transition lock. Lock order: VM locks
// before drive locks, drive locks in ID order.
func (t *driveTiering) lockDrive(ctx context.Context, id string) (func(), error) {
	t.locksMu.Lock()
	l := t.locks[id]
	if l == nil {
		l = &vmLock{ch: make(chan struct{}, 1)}
		t.locks[id] = l
	}
	l.refs++
	t.locksMu.Unlock()
	unref := func() {
		t.locksMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(t.locks, id)
		}
		t.locksMu.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		return func() { <-l.ch; unref() }, nil
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
}

func (t *driveTiering) noteUsed(id string, at time.Time) {
	t.usedMu.Lock()
	if at.After(t.lastUsed[id]) {
		t.lastUsed[id] = at
	}
	t.usedMu.Unlock()
}

func (t *driveTiering) forget(id string) {
	t.usedMu.Lock()
	delete(t.lastUsed, id)
	delete(t.oversized, id)
	t.usedMu.Unlock()
}

// shouldLogOffloadErr reports whether an offload error is worth logging: an
// oversize refusal repeats every scan, so it is logged once per drive.
func (t *driveTiering) shouldLogOffloadErr(id string, err error) bool {
	if !errors.Is(err, errOversized) {
		return true
	}
	t.usedMu.Lock()
	defer t.usedMu.Unlock()
	if t.oversized[id] {
		return false
	}
	t.oversized[id] = true
	return true
}

func (t *driveTiering) clearOversized(id string) {
	t.usedMu.Lock()
	delete(t.oversized, id)
	t.usedMu.Unlock()
}

// noteDriveUsed records that the drive was just used (for example detached),
// which restarts its idle cooldown.
func (s *VMService) noteDriveUsed(id string) {
	if s.tieringOn() {
		s.tiering.noteUsed(id, s.tierNow())
	}
}

// holdDrivesHot stages every cold drive in drives back to the hot tier and
// keeps them there until release is called: while held, idle tiering can't
// move them. The caller holds the locks of the VMs the drives are attached
// to, if any (VM locks come first). It is a no-op when tiering is off.
func (s *VMService) holdDrivesHot(ctx context.Context, drives []*domain.Drive) (release func(), err error) {
	release = func() {}
	if len(drives) == 0 {
		return release, nil
	}
	if !s.tieringOn() {
		// Nothing can stage a drive back: say so instead of failing later
		// on a volume that isn't there.
		for _, d := range drives {
			if t := d.EffectiveTier(); t != domain.DriveTierHot {
				return release, fmt.Errorf("drive %q is %s; drive tiering is off, so it can't be staged back "+
					"(set cold-drives-dir on a btrfs drives dir, then run `nexus drive stage-hot %s`): %w",
					d.Name, t, d.Name, domain.ErrInvalidState)
			}
		}
		return release, nil
	}
	ids := make([]string, 0, len(drives))
	for _, d := range drives {
		if !slices.Contains(ids, d.ID) {
			ids = append(ids, d.ID)
		}
	}
	slices.Sort(ids)
	var unlocks []func()
	release = func() {
		now := s.tierNow()
		for i := len(unlocks) - 1; i >= 0; i-- {
			s.tiering.noteUsed(ids[i], now)
			unlocks[i]()
		}
	}
	for _, id := range ids {
		unlock, err := s.tiering.lockDrive(ctx, id)
		if err != nil {
			release()
			return func() {}, err
		}
		unlocks = append(unlocks, unlock)
		d, err := s.driveStore.GetDrive(ctx, id)
		if err != nil {
			release()
			return func() {}, err
		}
		if err := s.stageHotLocked(ctx, d); err != nil {
			release()
			return func() {}, err
		}
	}
	return release, nil
}

// holdDriveHot is holdDrivesHot for one drive.
func (s *VMService) holdDriveHot(ctx context.Context, d *domain.Drive) (func(), error) {
	return s.holdDrivesHot(ctx, []*domain.Drive{d})
}

// setTier records the drive's tier in the store and on d.
func (s *VMService) setTier(ctx context.Context, d *domain.Drive, tier domain.DriveTier) error {
	now := s.tierNow()
	if err := s.driveStore.UpdateDriveTier(ctx, d.ID, tier, now); err != nil {
		return fmt.Errorf("record drive %s tier %s: %w", d.Name, tier, err)
	}
	d.Tier, d.TierUpdatedAt = tier, &now
	return nil
}

// stageHotLocked moves a cold drive back to the hot tier. The caller holds
// the drive's lock. A failure leaves no hot volume and the drive cold.
func (s *VMService) stageHotLocked(ctx context.Context, d *domain.Drive) (retErr error) {
	switch d.EffectiveTier() {
	case domain.DriveTierHot:
		return nil
	case domain.DriveTierCold:
	default:
		// A transition in progress holds the lock, so this is one a crash
		// interrupted; recovery should have settled it.
		return fmt.Errorf("drive %q is %s; restart recovery has not settled it: %w", d.Name, d.Tier, domain.ErrInvalidState)
	}
	start := time.Now()
	if err := s.setTier(ctx, d, domain.DriveTierMigratingToHot); err != nil {
		return err
	}
	// Cleanup and the tier record must happen even if the caller gives up.
	cleanCtx := context.WithoutCancel(ctx)
	received := false
	defer func() {
		if retErr == nil {
			return
		}
		if received {
			if err := s.storage.DeleteVolume(cleanCtx, d.Name); err != nil {
				log.Error("tiering: remove partly staged drive", "drive", d.Name, "err", err)
			}
		}
		if err := s.setTier(cleanCtx, d, domain.DriveTierCold); err != nil {
			log.Error("tiering: return drive to cold", "drive", d.Name, "err", err)
		}
	}()

	rc, _, err := s.tiering.cold.GetStream(ctx, d.ID)
	if err != nil {
		return fmt.Errorf("stage drive %q from cold tier: %w", d.Name, err)
	}
	defer rc.Close() //nolint:errcheck // read-only
	if err := s.storage.ReceiveVolume(ctx, d.Name, rc, d.SizeBytes); err != nil {
		return fmt.Errorf("stage drive %q from cold tier: %w", d.Name, err)
	}
	received = true
	// The receive may stop at the stream's end command; reading the rest
	// checks the digest before the volume is trusted.
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return fmt.Errorf("stage drive %q from cold tier: verify: %w", d.Name, err)
	}
	if err := s.storage.SetVolumeQuota(ctx, d.Name, d.SizeBytes); err != nil {
		return fmt.Errorf("stage drive %q from cold tier: limit volume: %w", d.Name, err)
	}
	// The received volume must be on disk before the drive is recorded hot:
	// until then the cold stream is the only durable copy.
	if err := s.syncVolumes(ctx, d.Name); err != nil {
		return fmt.Errorf("stage drive %q from cold tier: sync: %w", d.Name, err)
	}
	// UpdateDriveTier returns once the hot record is durable, so from here
	// the hot volume is the drive's copy and the stream may go.
	if err := s.setTier(ctx, d, domain.DriveTierHot); err != nil {
		return err
	}
	if err := s.tiering.cold.DeleteStream(cleanCtx, d.ID); err != nil {
		// Harmless: the next offload drops it first, DeleteDrive removes it.
		log.Warn("tiering: remove cold stream of staged drive", "drive", d.Name, "err", err)
	}
	s.syncDrive(cleanCtx, d)
	log.Info("drive staged to hot tier", "drive", d.Name, "took", time.Since(start).Round(time.Millisecond))
	return nil
}

// offloadLocked moves a hot drive to the cold tier. The caller holds the
// drive's lock and the locks of every VM it is attached to, all stopped.
// A failure leaves the drive hot with its volume and no cold stream.
func (s *VMService) offloadLocked(ctx context.Context, d *domain.Drive) (retErr error) {
	start := time.Now()
	// A credential never goes to the cold store.
	if cur, err := s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return err
	} else if err := refuseProtected(cur, "offload"); err != nil {
		return err
	}
	if err := s.tiering.cold.Ready(ctx); err != nil {
		return fmt.Errorf("offload drive %q: %w", d.Name, err)
	}
	// Staging back bounds the receive at the drive's size, so a drive that
	// outgrew it (no quota enforcement) could never come back.
	if u, ok := s.storage.(volumeUsager); ok && d.SizeBytes > 0 {
		used, err := u.VolumeUsage(ctx, d.Name)
		if err != nil {
			return fmt.Errorf("offload drive %q: %w", d.Name, err)
		}
		if used > d.SizeBytes {
			return fmt.Errorf("offload drive %q: it uses %d bytes, over its %d byte size, so it could not be staged back; keeping it hot: %w: %w",
				d.Name, used, d.SizeBytes, errOversized, domain.ErrInvalidState)
		}
	}
	if err := s.setTier(ctx, d, domain.DriveTierMigratingToCold); err != nil {
		return err
	}
	cleanCtx := context.WithoutCancel(ctx)
	recordedCold := false
	defer func() {
		if retErr == nil {
			return
		}
		// The hot volume is still there: it becomes the drive's copy again,
		// durably, before the stream goes.
		if err := s.setTier(cleanCtx, d, domain.DriveTierHot); err != nil {
			log.Error("tiering: return drive to hot", "drive", d.Name, "err", err)
			if recordedCold {
				// Recorded cold with the volume still there: keep the
				// stream, recovery quarantines the volume at the next start.
				return
			}
		}
		if err := s.tiering.cold.DeleteStream(cleanCtx, d.ID); err != nil {
			log.Error("tiering: remove partial cold stream", "drive", d.Name, "err", err)
		}
	}()

	// A stream left over from an earlier stage (whose removal failed) is
	// dropped first, so a stream is never replaced in place.
	if err := s.tiering.cold.DeleteStream(ctx, d.ID); err != nil {
		return fmt.Errorf("offload drive %q: clear old cold stream: %w", d.Name, err)
	}
	pr, pw := io.Pipe()
	sendDone := make(chan error, 1)
	go func() {
		err := s.storage.SendVolume(ctx, d.Name, pw)
		pw.CloseWithError(err)
		sendDone <- err
	}()
	size, sum, putErr := s.tiering.cold.PutStream(ctx, d.ID, pr)
	// Unblocks the sender if the store stopped reading early.
	pr.CloseWithError(errors.New("cold store stopped reading"))
	sendErr := <-sendDone
	if sendErr != nil {
		return fmt.Errorf("offload drive %q: send: %w", d.Name, sendErr)
	}
	if putErr != nil {
		return fmt.Errorf("offload drive %q: %w", d.Name, putErr)
	}
	// Read what was written back, to the end, before trusting it (on a
	// network filesystem especially).
	if err := s.verifyColdStream(ctx, d.ID, sum); err != nil {
		return fmt.Errorf("offload drive %q: %w", d.Name, err)
	}
	// The stream is durable and checked. Record the drive cold, durably,
	// before the hot volume goes: the volume may only be removed once
	// nothing can bring the drive back to it.
	if err := s.setTier(ctx, d, domain.DriveTierCold); err != nil {
		return fmt.Errorf("offload drive %q: %w", d.Name, err)
	}
	recordedCold = true
	if err := s.storage.DeleteVolume(ctx, d.Name); err != nil {
		if still, xerr := s.volumeExists(d.Name); xerr == nil && !still {
			log.Warn("tiering: hot volume removal reported an error but the volume is gone", "drive", d.Name, "err", err)
		} else {
			return fmt.Errorf("offload drive %q: remove hot volume: %w", d.Name, err)
		}
	}
	if err := s.syncVolumes(cleanCtx, d.Name); err != nil {
		// A removal that didn't reach the disk leaves a cold drive with a
		// hot volume; recovery quarantines it.
		log.Warn("tiering: sync after removing hot volume", "drive", d.Name, "err", err)
	}
	s.syncDrive(cleanCtx, d)
	log.Info("drive offloaded to cold tier", "drive", d.Name, "stream_bytes", size,
		"took", time.Since(start).Round(time.Millisecond))
	return nil
}

// verifyColdStream reads the drive's cold stream to the end, which checks
// it against its recorded digest, and checks that digest is want (when set).
func (s *VMService) verifyColdStream(ctx context.Context, id, want string) error {
	rc, sum, err := s.tiering.cold.GetStream(ctx, id)
	if err != nil {
		return fmt.Errorf("read back cold stream: %w", err)
	}
	defer rc.Close() //nolint:errcheck // read-only
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return fmt.Errorf("read back cold stream: %w", err)
	}
	if want != "" && sum != want {
		return fmt.Errorf("read back cold stream: digest %s, want %s", sum, want)
	}
	return nil
}

// driveIdleSince returns when the drive was last in use, as far as tiering
// knows, and whether it may be offloaded at all now (every VM it is
// attached to stopped).
func (s *VMService) driveIdleSince(ctx context.Context, d *domain.Drive) (time.Time, bool) {
	last := d.CreatedAt
	if d.TierUpdatedAt != nil && d.TierUpdatedAt.After(last) {
		last = *d.TierUpdatedAt
	}
	if s.tiering.started.After(last) {
		last = s.tiering.started
	}
	s.tiering.usedMu.Lock()
	if u := s.tiering.lastUsed[d.ID]; u.After(last) {
		last = u
	}
	s.tiering.usedMu.Unlock()
	for _, a := range d.Attachments {
		vm, err := s.store.Get(ctx, a.VMID)
		if err != nil {
			return last, false
		}
		switch vm.State {
		case domain.VMStateStopped, domain.VMStateCreated:
		default:
			return last, false
		}
		if s.isStopping(vm.ID) || s.restartInFlight(vm.ID) {
			// A pending or running automatic restart will start it.
			return last, false
		}
		since := vm.CreatedAt
		if vm.StoppedAt != nil {
			since = *vm.StoppedAt
		}
		if since.After(last) {
			last = since
		}
	}
	return last, true
}

// TierIdleDrives offloads hot, unpinned drives that have been idle for the
// configured cooldown at now, at most MaxConcurrent at a time. It returns how
// many drives it moved to the cold tier.
func (s *VMService) TierIdleDrives(ctx context.Context, now time.Time) int {
	if !s.tieringOn() || s.tiering.cfg.NoOffload {
		return 0
	}
	if err := s.tiering.cold.Ready(ctx); err != nil {
		log.Error("tiering: cold drive store not ready; not offloading", "err", err)
		return 0
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		log.Warn("tiering: list drives", "err", err)
		return 0
	}
	cooldown := s.tiering.cfg.IdleCooldown
	var candidates []*domain.Drive
	for _, d := range drives {
		if d.PinHot || d.EffectiveTier() != domain.DriveTierHot {
			continue
		}
		if last, ok := s.driveIdleSince(ctx, d); ok && now.Sub(last) >= cooldown {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		return 0
	}
	sem := make(chan struct{}, s.tiering.cfg.MaxConcurrent)
	var wg sync.WaitGroup
	var mu sync.Mutex
	moved := 0
	for _, d := range candidates {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return moved
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ok, err := s.tryOffload(ctx, d.ID, now)
			if err != nil && s.tiering.shouldLogOffloadErr(d.ID, err) {
				log.Warn("tiering: offload failed", "drive", d.Name, "err", err)
			}
			if ok {
				s.tiering.clearOversized(d.ID)
			}
			if ok {
				mu.Lock()
				moved++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return moved
}

// tryOffload takes the locks of the drive's VMs and the drive without
// waiting long, checks again that the drive is idle, and offloads it.
func (s *VMService) tryOffload(ctx context.Context, id string, now time.Time) (bool, error) {
	d, err := s.driveStore.GetDrive(ctx, id)
	if err != nil {
		return false, err
	}
	if d.CredentialProtected {
		return false, nil // stays hot for good
	}
	vmIDs := make([]string, 0, len(d.Attachments))
	for _, a := range d.Attachments {
		vmIDs = append(vmIDs, a.VMID)
	}
	slices.Sort(vmIDs)
	var unlocks []func()
	defer func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}()
	try := func(lock func(context.Context) (func(), error)) bool {
		lctx, cancel := context.WithTimeout(ctx, tierLockWait)
		defer cancel()
		unlock, err := lock(lctx)
		if err != nil {
			return false
		}
		unlocks = append(unlocks, unlock)
		return true
	}
	for _, vmID := range vmIDs {
		if !try(func(c context.Context) (func(), error) { return s.lockVM(c, vmID) }) {
			return false, nil // busy; next scan
		}
	}
	if !try(func(c context.Context) (func(), error) { return s.tiering.lockDrive(c, id) }) {
		return false, nil
	}
	// Check again under the locks.
	if d, err = s.driveStore.GetDrive(ctx, id); err != nil {
		return false, err
	}
	if d.PinHot || d.EffectiveTier() != domain.DriveTierHot {
		return false, nil
	}
	for _, a := range d.Attachments {
		if !slices.Contains(vmIDs, a.VMID) {
			return false, nil // attached meanwhile; next scan
		}
	}
	if last, ok := s.driveIdleSince(ctx, d); !ok || now.Sub(last) < s.tiering.cfg.IdleCooldown {
		return false, nil
	}
	// A drive an enabled schedule matches keeps a hot copy of what it held.
	if err := s.preOffloadSnapshotLocked(ctx, d); err != nil {
		return false, err
	}
	if err := s.offloadLocked(ctx, d); err != nil {
		return false, err
	}
	return true, nil
}

// volumeExists reports whether the drive's hot volume exists.
func (s *VMService) volumeExists(name string) (bool, error) {
	if ve, ok := s.storage.(interface{ VolumeExists(string) (bool, error) }); ok {
		return ve.VolumeExists(name)
	}
	_, err := os.Lstat(s.storage.VolumePath(name))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// RecoverDriveTiers settles drives a crash left between tiers: a drive
// moving to cold goes back to hot if its volume is still there (dropping the
// partial stream), else to cold if its stream is complete; a drive moving to
// hot goes back to cold if its stream is still there, else to hot. It never
// deletes a hot volume: one it can't keep (a staged volume beside a kept
// stream, or a cold drive's leftover) is quarantined. It returns how many
// drives it changed.
func (s *VMService) RecoverDriveTiers(ctx context.Context) int {
	if !s.tieringOn() {
		return 0
	}
	// Without the store's marker, a missing stream may only mean the store
	// isn't mounted: settling anything on that would be guessing.
	if err := s.tiering.cold.Ready(ctx); err != nil {
		log.Error("tiering recovery: cold drive store not ready; leaving interrupted drives as they are", "err", err)
		return 0
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		log.Error("tiering recovery: list drives", "err", err)
		return 0
	}
	fixed := 0
	for _, d := range drives {
		tier := d.EffectiveTier()
		if tier == domain.DriveTierHot {
			continue
		}
		unlock, err := s.tiering.lockDrive(ctx, d.ID)
		if err != nil {
			return fixed
		}
		if s.recoverDrive(ctx, d) {
			fixed++
		}
		unlock()
	}
	return fixed
}

func (s *VMService) recoverDrive(ctx context.Context, d *domain.Drive) bool {
	if err := s.tiering.cold.Ready(ctx); err != nil {
		log.Error("tiering recovery: cold drive store not ready", "drive", d.Name, "err", err)
		return false
	}
	hot, err := s.volumeExists(d.Name)
	if err != nil {
		log.Error("tiering recovery: check hot volume", "drive", d.Name, "err", err)
		return false
	}
	cold, err := s.tiering.cold.Exists(ctx, d.ID)
	if err != nil {
		log.Error("tiering recovery: check cold stream", "drive", d.Name, "err", err)
		return false
	}
	settle := func(tier domain.DriveTier) bool {
		if err := s.setTier(ctx, d, tier); err != nil {
			log.Error("tiering recovery: record tier", "drive", d.Name, "err", err)
			return false
		}
		s.syncDrive(ctx, d)
		log.Info("tiering recovery: settled drive", "drive", d.Name, "tier", tier)
		return true
	}
	switch d.EffectiveTier() {
	case domain.DriveTierMigratingToCold:
		switch {
		case hot:
			if err := s.tiering.cold.DeleteStream(ctx, d.ID); err != nil {
				log.Warn("tiering recovery: remove partial cold stream", "drive", d.Name, "err", err)
			}
			return settle(domain.DriveTierHot)
		case cold:
			return settle(domain.DriveTierCold)
		}
		log.Error("tiering recovery: drive has neither a hot volume nor a cold stream", "drive", d.Name)
	case domain.DriveTierMigratingToHot:
		switch {
		case cold:
			if hot {
				// Most likely a stage cut short before the hot record; but
				// if the database lost a hot record, the volume holds newer
				// writes. Keep it either way.
				if err := s.quarantineVolume(ctx, d, "drive was migrating to hot and still has its cold stream"); err != nil {
					log.Error("tiering recovery: quarantine staged volume", "drive", d.Name, "err", err)
					return false
				}
			}
			return settle(domain.DriveTierCold)
		case hot:
			return settle(domain.DriveTierHot)
		}
		log.Error("tiering recovery: drive has neither a hot volume nor a cold stream", "drive", d.Name)
	case domain.DriveTierCold:
		switch {
		case !cold && hot:
			return settle(domain.DriveTierHot)
		case !cold:
			log.Error("tiering recovery: cold drive has no cold stream", "drive", d.Name)
		case hot:
			// The offload's volume removal didn't reach the disk. If the
			// stream is whole the leftover volume is moved aside (never
			// deleted: it may be newer, if the database lost a hot record);
			// if not, the volume is the good copy.
			if err := s.verifyColdStream(ctx, d.ID, ""); err != nil {
				log.Error("tiering recovery: cold stream of a drive with a leftover hot volume is damaged; keeping the volume",
					"drive", d.Name, "err", err)
				if err := s.tiering.cold.DeleteStream(ctx, d.ID); err != nil {
					log.Warn("tiering recovery: remove damaged cold stream", "drive", d.Name, "err", err)
				}
				return settle(domain.DriveTierHot)
			}
			if err := s.quarantineVolume(ctx, d, "cold drive still had a hot volume"); err != nil {
				log.Error("tiering recovery: quarantine leftover hot volume of cold drive", "drive", d.Name, "err", err)
				return false
			}
			return true
		}
	}
	return false
}

// PrepareDriveTiering runs at daemon start, before VMs are restored: with
// tiering on, it removes leftovers of interrupted transfers and settles
// interrupted transitions; with tiering off, it reports drives that are not
// hot, which can't be used until tiering is turned back on.
func (s *VMService) PrepareDriveTiering(ctx context.Context) {
	if s.driveStore == nil {
		return
	}
	if !s.tieringOn() {
		drives, err := s.driveStore.ListDrives(ctx)
		if err != nil {
			return
		}
		var notHot []string
		for _, d := range drives {
			if d.EffectiveTier() != domain.DriveTierHot {
				notHot = append(notHot, d.Name)
			}
		}
		if len(notHot) > 0 {
			log.Error("drive tiering is off but drives are not on the hot tier; VMs using them can't start "+
				"until tiering is turned back on and they are staged back (nexus drive stage-hot)",
				"count", len(notHot), "drives", notHot)
		}
		return
	}
	if err := s.tiering.cold.Ready(ctx); err != nil {
		log.Error("drive tiering: cold drive store not ready; skipping recovery and offloads until it is", "err", err)
		return
	}
	if sc, ok := s.storage.(stagingCleaner); ok {
		if n, err := sc.RemoveStaleStaging(ctx); err != nil {
			log.Warn("tiering: remove stale receive staging", "err", err)
		} else if n > 0 {
			log.Info("tiering: removed stale receive staging", "count", n)
		}
	}
	if drives, err := s.driveStore.ListDrives(ctx); err == nil {
		for _, d := range drives {
			if err := s.tiering.cold.RemoveTemp(ctx, d.ID); err != nil {
				log.Warn("tiering: remove leftover cold temp files", "drive", d.Name, "err", err)
			}
		}
	}
	if n := s.RecoverDriveTiers(ctx); n > 0 {
		log.Info("tiering recovery: settled drives", "count", n)
	}
}

// StartDriveTiering offloads idle drives every ScanInterval until ctx ends.
// It is a no-op when tiering is off or offloads are disabled. Call
// PrepareDriveTiering first.
func (s *VMService) StartDriveTiering(ctx context.Context) {
	if !s.tieringOn() {
		return
	}
	if s.tiering.cfg.NoOffload {
		log.Info("drive tiering in stage-back-only mode: cold drives are staged back when used, nothing is offloaded")
		return
	}
	interval := s.tiering.cfg.ScanInterval
	log.Info("drive tiering enabled", "cooldown", s.tiering.cfg.IdleCooldown, "scan_interval", interval,
		"max_concurrent", s.tiering.cfg.MaxConcurrent)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.TierIdleDrives(ctx, s.tierNow())
			}
		}
	}()
}

// SetDrivePinHot sets or clears the drive's pin_hot flag. A pinned drive is
// never offloaded; pinning a cold drive doesn't stage it back until it is
// next used (or StageDriveHot is called).
func (s *VMService) SetDrivePinHot(ctx context.Context, ref string, pin bool) (*domain.Drive, error) {
	if s.driveStore == nil {
		return nil, fmt.Errorf("drives not configured: %w", domain.ErrValidation)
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
	if d.PinHot == pin {
		return d, nil
	}
	if err := s.driveStore.UpdateDrivePinHot(ctx, d.ID, pin); err != nil {
		return nil, fmt.Errorf("store drive pin_hot: %w", err)
	}
	d = s.reloadDrive(ctx, d)
	d.PinHot = pin
	s.syncDrive(ctx, d)
	log.Info("drive pin_hot changed", "drive", d.Name, "pin_hot", pin, "principal", principalName(ctx))
	return d, nil
}

// StageDriveHot stages a cold drive back to the hot tier now, instead of
// when it is next used. It does nothing to a hot drive.
func (s *VMService) StageDriveHot(ctx context.Context, ref string) (*domain.Drive, error) {
	if s.driveStore == nil {
		return nil, fmt.Errorf("drives not configured: %w", domain.ErrValidation)
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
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
	release, err := s.holdDriveHot(ctx, d)
	if err != nil {
		return nil, err
	}
	release()
	return s.reloadDrive(ctx, d), nil
}

// deleteDriveDataLocked removes the drive's data, wherever its tier keeps
// it. The caller holds the drive's tier lock when tiering is configured.
func (s *VMService) deleteDriveDataLocked(ctx context.Context, d *domain.Drive) error {
	switch d.EffectiveTier() {
	case domain.DriveTierHot:
		if s.storage != nil {
			if err := s.storage.DeleteVolume(ctx, d.Name); err != nil {
				log.Error("delete drive: remove volume", "drive", d.Name, "id", d.ID, "err", err)
				return fmt.Errorf("delete drive %q: %w: %w", d.Name, domain.ErrStorageFailed, err)
			}
		}
		if s.coldCleanup != nil {
			// A stream a failed removal left behind, whatever the mode.
			if err := s.coldCleanup.DeleteStream(ctx, d.ID); err != nil {
				log.Warn("delete drive: remove leftover cold stream", "drive", d.Name, "err", err)
			}
		}
		if s.tiering != nil {
			s.tiering.forget(d.ID)
		}
		return nil
	case domain.DriveTierCold:
		return s.deleteColdStream(ctx, d)
	default:
		return fmt.Errorf("drive %q is %s; retry once it settles: %w", d.Name, d.Tier, domain.ErrInvalidState)
	}
}

// lockDriveTier takes the drive's tier lock when tiering is configured, and
// returns a no-op unlock otherwise.
func (s *VMService) lockDriveTier(ctx context.Context, id string) (func(), error) {
	if s.tiering == nil {
		return func() {}, nil
	}
	return s.tiering.lockDrive(ctx, id)
}

// deleteColdStream removes a drive's cold stream when deleting the drive.
func (s *VMService) deleteColdStream(ctx context.Context, d *domain.Drive) error {
	if s.coldCleanup == nil {
		return fmt.Errorf("drive %q is on the cold tier but no cold drive store is configured: %w", d.Name, domain.ErrInvalidState)
	}
	if err := s.coldCleanup.DeleteStream(ctx, d.ID); err != nil {
		return fmt.Errorf("delete cold stream: %w", err)
	}
	if s.tiering != nil {
		s.tiering.forget(d.ID)
	}
	return nil
}

// syncFilesystemOf flushes the whole filesystem holding dir (syncfs).
func syncFilesystemOf(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("sync filesystem of %s: %w", dir, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return fmt.Errorf("sync filesystem of %s: %w", dir, err)
	}
	return nil
}

// restartInFlight reports whether an automatic restart of VM id is pending
// or running.
func (s *VMService) restartInFlight(id string) bool {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	return s.restartsPending[id] != nil || s.restartsRunning[id] != nil
}
