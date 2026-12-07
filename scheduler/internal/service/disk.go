package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Setting keys of the disk watcher.
const (
	// keyDiskScan holds the last scan (a storedScan as JSON), so the page has it at once
	// after a restart of the daemon.
	keyDiskScan = "disk_scan"
	// keyDiskLow holds the names of the volumes that were low at the last warning, so a
	// restart of the daemon does not post the same warning again.
	keyDiskLow = "disk_low"
)

// CodeDiskUnreadable is the error code of a step that declares a disk need on a volume
// whose free space could not be read: the guard cannot say the step is safe.
const CodeDiskUnreadable = "disk_unreadable"

type storedScan struct {
	At      time.Time              `json:"at"`
	Seconds float64                `json:"seconds"`
	Error   string                 `json:"error,omitempty"`
	Roots   []domain.ModelRootScan `json:"roots"`
}

// diskWatch watches the volumes and measures the model roots. Free space is read by tick,
// which the runner's poll calls; the full scan runs in a goroutine of its own, one at a
// time, so it never holds up the runner or the free-space reading. It takes no lane:
// the scan is light IO at the lowest priority, and a model fetch must be able to run
// while it does.
type diskWatch struct {
	set     domain.DiskSettings
	rd      domain.DiskReader
	store   domain.Store
	note    domain.Notifier
	rec     domain.Recorder
	topic   string
	clock   func() time.Time
	log     *slog.Logger
	changes *Changes

	mu       sync.Mutex
	loaded   bool
	vols     []domain.VolumeStatus
	readAt   time.Time
	warned   map[string]bool // volumes whose low warning stands until they recover
	remount  bool            // a volume came back since the last scan: its roots are due
	scan     storedScan
	scanning bool
	ctx      context.Context // the scans' lifetime: the daemon's
	wg       sync.WaitGroup
}

func (w *diskWatch) now() time.Time {
	if w.clock != nil {
		return w.clock()
	}
	return time.Now()
}

// on reports whether anything is watched.
func (w *diskWatch) on() bool { return w != nil && w.set.Enabled() }

func (w *diskWatch) interval() time.Duration {
	m := w.set.ScanMinutes
	if m < domain.MinScanMinutes {
		m = domain.DefaultScanMin
	}
	return time.Duration(m) * time.Minute
}

// load reads what the store kept. Called with mu held.
func (w *diskWatch) load(ctx context.Context) {
	if w.loaded {
		return
	}
	w.loaded = true
	w.warned = map[string]bool{}
	if text, ok, err := w.store.GetSetting(ctx, keyDiskScan); err == nil && ok {
		var s storedScan
		if json.Unmarshal([]byte(text), &s) == nil {
			w.scan = s
		}
	}
	if text, ok, err := w.store.GetSetting(ctx, keyDiskLow); err == nil && ok {
		var names []string
		if json.Unmarshal([]byte(text), &names) == nil {
			for _, n := range names {
				w.warned[n] = true
			}
		}
	}
}

// status is a volume's status from a reading.
func volumeStatus(v domain.DiskVolume, f domain.VolumeFree) domain.VolumeStatus {
	s := domain.VolumeStatus{Name: v.Name, Path: v.Path, MinFreeGiB: v.MinFreeGiB, MinFreeBytes: int64(v.MinFreeGiB * float64(domain.GiB))}
	if f.NotMounted {
		s.Status = domain.VolumeNotMounted
		return s
	}
	if f.Error != "" {
		s.Status, s.Error = domain.VolumeUnknown, f.Error
		return s
	}
	s.SizeBytes, s.UsedBytes, s.FreeBytes = f.SizeBytes, f.UsedBytes, f.FreeBytes
	s.Status = domain.VolumeOK
	if f.FreeBytes < s.MinFreeBytes {
		s.Status = domain.VolumeLow
	}
	return s
}

// poll reads the free space of every volume, caches it, and posts the low-disk warning for
// a volume that fell below its minimum. A warning stands until the volume has recovered
// (free space at or above the minimum) and fallen again; an unreadable volume changes nothing.
func (w *diskWatch) poll(ctx context.Context) error {
	if !w.on() || len(w.set.Volumes) == 0 {
		return nil
	}
	paths := make([]string, len(w.set.Volumes))
	for i, v := range w.set.Volumes {
		paths[i] = v.Path
	}
	free, err := w.rd.Free(ctx, paths)
	if err == nil && len(free) != len(paths) {
		err = fmt.Errorf("%w (disk reading of the wrong length)", domain.ErrMachine)
	}
	w.mu.Lock()
	w.load(ctx)
	old := w.vols
	vols := make([]domain.VolumeStatus, len(w.set.Volumes))
	for i, v := range w.set.Volumes {
		if err != nil {
			vols[i] = volumeStatus(v, domain.VolumeFree{Error: "unreadable"})
			continue
		}
		vols[i] = volumeStatus(v, free[i])
	}
	w.vols, w.readAt = vols, w.now()
	var post []domain.VolumeStatus
	flagsChanged := false
	changed := len(old) != len(vols)
	for i, v := range vols {
		if i < len(old) && old[i].Status == domain.VolumeNotMounted && v.Status != domain.VolumeNotMounted && v.Status != domain.VolumeUnknown {
			w.remount = true
		}
		if i < len(old) && (old[i].Status != v.Status || old[i].FreeBytes/(domain.GiB/10) != v.FreeBytes/(domain.GiB/10)) {
			changed = true
		}
		switch v.Status {
		case domain.VolumeLow:
			if !w.warned[v.Name] {
				w.warned[v.Name] = true
				flagsChanged = true
				post = append(post, v)
			}
		case domain.VolumeOK:
			if w.warned[v.Name] {
				delete(w.warned, v.Name)
				flagsChanged = true
			}
		}
	}
	names := make([]string, 0, len(w.warned))
	for _, v := range w.set.Volumes {
		if w.warned[v.Name] {
			names = append(names, v.Name)
		}
	}
	w.mu.Unlock()
	if flagsChanged {
		if b, e := json.Marshal(names); e == nil {
			_ = w.store.SetSetting(ctx, keyDiskLow, string(b)) // also wakes the page
		}
	}
	for _, v := range post {
		w.warn(ctx, v)
	}
	if changed && !flagsChanged {
		w.changes.bump()
	}
	return err
}

// warn posts the warning for a volume that is low.
func (w *diskWatch) warn(ctx context.Context, v domain.VolumeStatus) {
	title := fmt.Sprintf("nexus disk low: %s %s GiB free, minimum %s GiB", v.Name, domain.FmtGiB(float64(v.FreeBytes)/float64(domain.GiB)), domain.FmtGiB(v.MinFreeGiB))
	w.log.Warn("disk low", "volume", v.Name, "free_bytes", v.FreeBytes, "min_free_gib", v.MinFreeGiB)
	if w.note == nil {
		return
	}
	n := domain.Notification{Topic: w.topic, Title: domain.SafeTitle(title), Priority: 4,
		Body: domain.SafeBody(map[string]any{"volume": v.Name, "free_bytes": v.FreeBytes, "min_free_gib": v.MinFreeGiB})}
	if err := w.note.Notify(ctx, n); err != nil {
		w.log.Warn("notification not queued", "title", n.Title, "error", err)
	}
}

// tick is one round of the watcher: the free space, and a scan when one is due.
func (w *diskWatch) tick(ctx context.Context) {
	if !w.on() {
		return
	}
	if err := w.poll(ctx); err != nil && ctx.Err() == nil {
		w.log.Warn("disk free space not read", "error", err)
	}
	if len(w.set.Roots) == 0 {
		return
	}
	w.mu.Lock()
	w.load(ctx)
	due := w.scan.At.IsZero() || w.remount || w.now().Sub(w.scan.At) >= w.interval()
	w.mu.Unlock()
	if due {
		_ = w.startScan(ctx)
	}
}

// run ticks until ctx ends: at the runner's idle poll.
func (w *diskWatch) run(ctx context.Context, every time.Duration) {
	if !w.on() {
		return
	}
	w.mu.Lock()
	w.ctx = ctx
	w.mu.Unlock()
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		w.tick(ctx)
		select {
		case <-ctx.Done():
			w.wg.Wait()
			return
		case <-t.C:
		}
	}
}

// startScan starts a scan in the background; ErrAlreadyScanning when one runs.
func (w *diskWatch) startScan(ctx context.Context) error {
	if !w.on() || len(w.set.Roots) == 0 {
		return domain.ErrDiskOff
	}
	w.mu.Lock()
	if w.scanning {
		w.mu.Unlock()
		return domain.ErrAlreadyScanning
	}
	w.scanning = true
	run := w.ctx
	w.mu.Unlock()
	if run == nil {
		run = context.WithoutCancel(ctx) // no watcher loop: the scan outlives the request
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.scanNow(run)
	}()
	w.changes.bump() // the page shows "scanning"
	return nil
}

// rootNotMounted reports whether the root's volume is known not to be mounted. Called
// with mu held.
func (w *diskWatch) rootNotMounted(r domain.DiskRoot) bool {
	if r.Volume == "" || len(w.vols) != len(w.set.Volumes) {
		return false
	}
	for i, v := range w.set.Volumes {
		if v.Name == r.Volume {
			return w.vols[i].Status == domain.VolumeNotMounted
		}
	}
	return false
}

// scanNow runs one scan and keeps the result. The caller has set scanning.
func (w *diskWatch) scanNow(ctx context.Context) {
	// A root on a volume that is not mounted is left out: it would measure the empty
	// mount point. It stays in the result as an empty entry.
	w.mu.Lock()
	w.remount = false
	var roots []string
	var at []int
	for i, r := range w.set.Roots {
		if w.rootNotMounted(r) {
			continue
		}
		roots = append(roots, r.Path)
		at = append(at, i)
	}
	w.mu.Unlock()
	began := w.now()
	var got []domain.ModelRootScan
	var err error
	if len(roots) > 0 {
		got, err = w.rd.Scan(ctx, roots)
		if err == nil && len(got) != len(roots) {
			err = fmt.Errorf("%w (scan of the wrong length)", domain.ErrMachine)
		}
	}
	var res []domain.ModelRootScan
	if err == nil {
		res = make([]domain.ModelRootScan, len(w.set.Roots))
		for i, r := range w.set.Roots {
			res[i] = domain.ModelRootScan{Path: r.Path, Models: []domain.ModelScan{}, Partials: domain.Partials{Largest: []domain.PartialFile{}}}
		}
		for k, i := range at {
			res[i] = got[k]
		}
	}
	w.mu.Lock()
	s := storedScan{At: w.now(), Seconds: w.now().Sub(began).Seconds(), Roots: w.scan.Roots}
	if err != nil {
		s.Error = err.Error()
		w.log.Warn("disk scan failed", "error", err)
	} else {
		s.Roots = res
	}
	w.scan, w.scanning = s, false
	b, _ := json.Marshal(s)
	w.mu.Unlock()
	if ctx.Err() == nil {
		_ = w.store.SetSetting(ctx, keyDiskScan, string(b)) // also wakes the page
	}
	w.changes.bump()
}

// Status is what GET /v1/disk answers, from the caches.
func (w *diskWatch) status(ctx context.Context) *domain.DiskStatus {
	st := &domain.DiskStatus{Volumes: []domain.VolumeStatus{}, Roots: []domain.DiskRootStatus{}}
	if !w.on() {
		return st
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.load(ctx)
	st.Enabled, st.ScanMinutes = true, int(w.interval()/time.Minute)
	if len(w.vols) == len(w.set.Volumes) {
		st.Volumes = append(st.Volumes, w.vols...)
	} else {
		for _, v := range w.set.Volumes {
			st.Volumes = append(st.Volumes, volumeStatus(v, domain.VolumeFree{Error: "not read yet"}))
		}
	}
	if !w.readAt.IsZero() {
		t := w.readAt
		st.ReadAt = &t
	}
	st.Scan.Scanning, st.Scan.Error = w.scanning, w.scan.Error
	if !w.scan.At.IsZero() {
		t := w.scan.At
		st.Scan.At, st.Scan.Seconds = &t, w.scan.Seconds
	}
	for i, r := range w.set.Roots {
		rs := domain.DiskRootStatus{Name: r.Name, Volume: r.Volume, ModelRootScan: domain.ModelRootScan{Path: r.Path, Models: []domain.ModelScan{}, Partials: domain.Partials{Largest: []domain.PartialFile{}}}}
		if w.rootNotMounted(r) {
			rs.NotMounted = true // the old numbers are not shown: the disk is not there
			st.Roots = append(st.Roots, rs)
			continue
		}
		if i < len(w.scan.Roots) && w.scan.Roots[i].Path == r.Path {
			rs.ModelRootScan = w.scan.Roots[i]
			if rs.Models == nil {
				rs.Models = []domain.ModelScan{}
			}
			if rs.Partials.Largest == nil {
				rs.Partials.Largest = []domain.PartialFile{}
			}
		}
		st.Roots = append(st.Roots, rs)
	}
	return st
}

// lines is the volumes' free space for the queue status; nil when none is watched.
func (w *diskWatch) lines() []domain.DiskLine {
	if !w.on() || len(w.set.Volumes) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.vols) != len(w.set.Volumes) {
		return nil
	}
	out := make([]domain.DiskLine, len(w.vols))
	for i, v := range w.vols {
		out[i] = domain.DiskLine{Name: v.Name, FreeBytes: v.FreeBytes, MinFreeBytes: v.MinFreeBytes, Status: v.Status}
	}
	return out
}

// guard decides whether a step that declares a disk need may start. It reads the volume's
// free space now (not the cache). code is "" when the step may start.
func (w *diskWatch) guard(ctx context.Context, d *domain.StepDisk) (code, detail string) {
	if d == nil {
		return "", ""
	}
	vol, ok := w.set.Volume(d.Volume)
	if !ok || w.rd == nil {
		return CodeDiskUnreadable, fmt.Sprintf("%s: the volume is not configured on this daemon", d.Volume)
	}
	free, err := w.rd.Free(ctx, []string{vol.Path})
	if err == nil && len(free) == 1 && free[0].NotMounted {
		return domain.CodeDiskUnavailable, domain.DiskUnavailableDetail(vol.Name, vol.Path)
	}
	if err != nil || len(free) != 1 || free[0].Error != "" {
		return CodeDiskUnreadable, fmt.Sprintf("%s: the free space could not be read", d.Volume)
	}
	if ok, detail := domain.DiskGuard(vol.Name, free[0].FreeBytes, vol.MinFreeGiB, d.ExpectGiB); !ok {
		return domain.CodeDiskLow, detail
	}
	return "", ""
}

// Disk returns the disk status from the caches; Enabled is false when nothing is watched.
func (s *Service) Disk(ctx context.Context) (*domain.DiskStatus, error) {
	st := s.disk.status(ctx)
	st.Tiering = s.tier.status(ctx)
	return st, nil
}

// DiskRescan starts a full scan now. ErrAlreadyScanning when one is running; ErrDiskOff
// when no model root is configured.
func (s *Service) DiskRescan(ctx context.Context) error {
	if !s.disk.on() {
		return domain.ErrDiskOff
	}
	return s.disk.startScan(ctx)
}
