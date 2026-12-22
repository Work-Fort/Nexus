// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/charmbracelet/log"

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
type ColdDriveConfig struct {
	Enabled       bool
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

	usedMu   sync.Mutex
	lastUsed map[string]time.Time // last time each drive was used since start
}

// WithColdDrives enables drive tiering with cold as the cold store. It does
// nothing unless cfg.Enabled and cold is set; tiering also needs a storage
// backend (WithStorage).
func WithColdDrives(cfg ColdDriveConfig, cold domain.ColdDriveStore) func(*VMService) {
	return func(s *VMService) {
		if !cfg.Enabled || cold == nil {
			return
		}
		s.tiering = &driveTiering{
			cfg:      cfg.withDefaults(),
			cold:     cold,
			started:  time.Now().UTC(),
			locks:    make(map[string]*vmLock),
			lastUsed: make(map[string]time.Time),
		}
	}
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
	if !s.tieringOn() || len(drives) == 0 {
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
	if err := s.setTier(ctx, d, domain.DriveTierHot); err != nil {
		return err
	}
	if err := s.tiering.cold.DeleteStream(cleanCtx, d.ID); err != nil {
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
	if err := s.setTier(ctx, d, domain.DriveTierMigratingToCold); err != nil {
		return err
	}
	cleanCtx := context.WithoutCancel(ctx)
	defer func() {
		if retErr == nil {
			return
		}
		if err := s.tiering.cold.DeleteStream(cleanCtx, d.ID); err != nil {
			log.Error("tiering: remove partial cold stream", "drive", d.Name, "err", err)
		}
		if err := s.setTier(cleanCtx, d, domain.DriveTierHot); err != nil {
			log.Error("tiering: return drive to hot", "drive", d.Name, "err", err)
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
	size, _, putErr := s.tiering.cold.PutStream(ctx, d.ID, pr)
	// Unblocks the sender if the store stopped reading early.
	pr.CloseWithError(errors.New("cold store stopped reading"))
	sendErr := <-sendDone
	if sendErr != nil {
		return fmt.Errorf("offload drive %q: send: %w", d.Name, sendErr)
	}
	if putErr != nil {
		return fmt.Errorf("offload drive %q: %w", d.Name, putErr)
	}
	// The stream is durable; only now may the hot volume go.
	if err := s.storage.DeleteVolume(ctx, d.Name); err != nil {
		return fmt.Errorf("offload drive %q: remove hot volume: %w", d.Name, err)
	}
	if err := s.setTier(cleanCtx, d, domain.DriveTierCold); err != nil {
		// The hot volume is gone; recovery marks it cold at the next start.
		return nil //nolint:nilerr // the data is safe in the cold store
	}
	s.syncDrive(cleanCtx, d)
	log.Info("drive offloaded to cold tier", "drive", d.Name, "stream_bytes", size,
		"took", time.Since(start).Round(time.Millisecond))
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
		if s.isStopping(vm.ID) {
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
	if !s.tieringOn() {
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
			if err != nil {
				log.Warn("tiering: offload failed", "drive", d.Name, "err", err)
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
// hot goes back to cold (dropping a staged volume) if its stream is still
// there, else to hot. It returns how many drives it changed.
func (s *VMService) RecoverDriveTiers(ctx context.Context) int {
	if !s.tieringOn() {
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
				if err := s.storage.DeleteVolume(ctx, d.Name); err != nil {
					log.Error("tiering recovery: remove partly staged volume", "drive", d.Name, "err", err)
					return false
				}
			}
			return settle(domain.DriveTierCold)
		case hot:
			return settle(domain.DriveTierHot)
		}
		log.Error("tiering recovery: drive has neither a hot volume nor a cold stream", "drive", d.Name)
	case domain.DriveTierCold:
		if !cold {
			if hot {
				return settle(domain.DriveTierHot)
			}
			log.Error("tiering recovery: cold drive has no cold stream", "drive", d.Name)
		}
	}
	return false
}

// StartDriveTiering settles interrupted transitions, then offloads idle
// drives every ScanInterval until ctx ends. It is a no-op when tiering is off.
func (s *VMService) StartDriveTiering(ctx context.Context) {
	if !s.tieringOn() {
		return
	}
	if n := s.RecoverDriveTiers(ctx); n > 0 {
		log.Info("tiering recovery: settled drives", "count", n)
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
// next used.
func (s *VMService) SetDrivePinHot(ctx context.Context, ref string, pin bool) (*domain.Drive, error) {
	if s.driveStore == nil {
		return nil, fmt.Errorf("drives not configured: %w", domain.ErrValidation)
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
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
	log.Info("drive pin_hot changed", "drive", d.Name, "pin_hot", pin)
	return d, nil
}

// deleteColdStream removes a drive's cold stream when deleting the drive.
func (s *VMService) deleteColdStream(ctx context.Context, d *domain.Drive) error {
	if s.tiering == nil {
		return fmt.Errorf("drive %q is on the cold tier but tiering is not configured: %w", d.Name, domain.ErrInvalidState)
	}
	if err := s.tiering.cold.DeleteStream(ctx, d.ID); err != nil {
		return fmt.Errorf("delete cold stream: %w", err)
	}
	s.tiering.forget(d.ID)
	return nil
}
