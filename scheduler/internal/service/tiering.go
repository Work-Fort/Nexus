package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Tiering: the daemon moves models between the fast models disk and cold storage itself (see
// README, "Tiering"). A unit of a model (domain.TierUnits) is retired (copied to cold storage,
// checked against the sums made while it was read, removed from the fast disk) when a step's
// disk check would fail, and staged (copied back, checked against the cold manifest) before a
// job starts when the models its engine needs are not on the fast disk. Moves run one at a time.

// Setting keys of tiering.
const (
	// keyModelUse holds when each unit of the fast root was last used by a job (a map of unit
	// to time as JSON): the least recently used unit is retired first.
	keyModelUse = "model_use"
	// keyTierMoves holds the last moves, newest last, for the Disk page.
	keyTierMoves = "tier_moves"
)

const (
	maxModelUse  = 2000
	maxTierMoves = 20
	// tierPoll is how often the progress of a copy is read.
	tierPoll = 3 * time.Second
	// holdTTL is how long a peer's hold lasts without a heartbeat; the peer renews every holdBeat.
	holdTTL  = 2 * time.Minute
	holdBeat = 30 * time.Second
)

// tierer is the tiering of one daemon. It is off (on() is false) unless disk.tiering is set.
type tierer struct {
	plan   domain.TierPlan
	ok     bool
	view   bool // tiering is off but the roots resolve: status() previews
	mover  tierMachine
	cold   coldStore
	disk   *diskWatch
	store  domain.Store
	policy *domain.Policy
	live   *atomic.Pointer[domain.Policy] // the reloadable policy, when set (Service.ReloadPolicy)
	clock  func() time.Time
	log    *slog.Logger
	change *Changes
	poll   time.Duration
	peers  domain.TierPeers
	// beat is how often a hold on a peer is renewed; holdTTL how long a hold this daemon gave
	// lasts without a heartbeat.
	beat    time.Duration
	holdTTL time.Duration
	hmu     sync.Mutex
	vmu     sync.Mutex // guards the unit list of the status, kept for unitViewTTL
	vAt     time.Time
	vUnits  []domain.TierPreviewUnit
	vWarn   []string
	vErr    string
	kmu     sync.Mutex // guards the keep warnings cache
	kwAt    time.Time
	kw      []string
	holds   map[string]*heldUnit

	// intakes are the units peers asked this daemon to take into its cold root (tiering_intake.go);
	// life is what ends them when the daemon stops, iwg waits for them.
	imu     sync.Mutex
	intakes map[string]*intakeRun
	life    context.Context
	iwg     sync.WaitGroup
	// recoverPending: a removal begun before a stop was left alone because cold storage on a
	// peer did not answer at start-up; it is resolved before the next move.
	recoverPending bool

	// mu serializes the moves of units: two lanes never move a unit at once. A retire holds it
	// for one unit at a time; a stage for the whole stage, and not at all when every model it
	// needs is on the fast disk.
	mu sync.Mutex
	// offMu is held while a retired unit is taken off the fast disk and while a stage looks
	// whether its models are there, so a stage never finds a unit that is going.
	offMu sync.Mutex
	// umu guards the use stamps (keyModelUse), so that stamping never waits for a move.
	umu         sync.Mutex
	maxManifest int // 0 uses domain.TierMaxManifest
}

func newTierer(cfg Config, d Deps, disk *diskWatch, changes *Changes) *tierer {
	t := &tierer{mover: d.Machine, disk: disk, store: d.Store, policy: cfg.Policy, clock: cfg.Now, log: d.Log, change: changes, poll: tierPoll, peers: d.TierPeers, beat: holdBeat, holdTTL: holdTTL, holds: map[string]*heldUnit{}}
	t.plan, t.ok = cfg.Policy.Disk.Tier()
	if !t.ok && !cfg.Policy.Disk.Tiering.Enabled {
		t.plan, t.view = cfg.Policy.Disk.TierPlan()
	}
	if t.plan.ColdPeer != nil {
		t.cold = &peerCold{peerSource: peerSource{t: t, cfg: *t.plan.ColdPeer}}
	} else {
		t.cold = &coldSide{t: t}
	}
	t.intakes = map[string]*intakeRun{}
	return t
}

// coldWords names cold storage in a sentence: "cold storage", or "store's cold storage".
func (t *tierer) coldWords() string {
	if t.plan.ColdPeer != nil {
		return t.plan.ColdPeer.Peer + "'s cold storage"
	}
	return "cold storage"
}

func (t *tierer) on() bool { return t != nil && t.ok }

func (t *tierer) now() time.Time {
	if t.clock != nil {
		return t.clock()
	}
	return time.Now()
}

// fastEngine reports whether an engine's models live on the fast root: only then does a job
// of the engine need models from it.
func (t *tierer) fastEngine(set *domain.EngineSettings) bool {
	return set != nil && path.Clean(set.ModelsRootHost) == t.plan.Fast.Path
}

// needs lists the paths, relative to the models root, that the job's engine needs on the fast
// root (a file is often one shard of a split set; the unit that holds it is what moves).
func (t *tierer) needs(spec domain.ServerSpec) []string {
	if spec.Engine == "" { // the baseline server or an inline block: container paths of the fast root
		if paths := domain.TierServerPaths(t.plan, spec); len(paths) > 0 {
			return paths
		}
		return nil
	}
	pol := t.policy
	if t.live != nil {
		pol = t.live.Load()
	}
	set := pol.Engine(spec.Engine)
	if !t.fastEngine(set) {
		return nil
	}
	return domain.EngineModelPaths(set, spec)
}

// fastUnits lists the units on the fast root.
func (t *tierer) fastUnits(ctx context.Context) ([]domain.TierUnit, error) {
	files, err := t.mover.Files(ctx, t.plan.Fast.Path)
	if err != nil {
		return nil, err
	}
	return domain.TierUnits(files), nil
}

// pinnedStates are the states of the jobs whose models must stay: every job that has not
// ended, in either lane (a paused job holds its server, a running one its engine).
var pinnedStates = []domain.JobState{domain.JobPending, domain.JobInstalling, domain.JobRunning, domain.JobPaused, domain.JobCollecting, domain.JobRestoring}

// pinned returns the units, among units, that jobs which have not ended need. The jobs carry
// their engine state's settings (a state fills in the job's server block when the job is submitted).
func (t *tierer) pinned(ctx context.Context, units []domain.TierUnit) (map[string]bool, error) {
	pins := map[string]bool{}
	for offset := 0; ; {
		jobs, total, err := t.store.ListJobs(ctx, domain.JobFilter{States: pinnedStates, Limit: 200, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			found, _ := domain.TierNeeded(units, t.needs(j.Spec.Server))
			for _, u := range found {
				pins[u.Rel] = true
			}
		}
		offset += len(jobs)
		if len(jobs) == 0 || offset >= total {
			return pins, nil
		}
	}
}

func (t *tierer) loadUse(ctx context.Context) map[string]time.Time {
	use := map[string]time.Time{}
	if text, ok, err := t.store.GetSetting(ctx, keyModelUse); err == nil && ok {
		_ = json.Unmarshal([]byte(text), &use)
	}
	return use
}

// keepWarnings lists the keep entries that match no unit on the fast root ("keep entry X matches
// no unit on <root>"), logging a changed list once. The fast root is listed at most once a
// minute; units, when given, is the listing the caller already has.
func (t *tierer) keepWarnings(ctx context.Context, units []domain.TierUnit, have bool) []string {
	t.kmu.Lock()
	defer t.kmu.Unlock()
	if !have && t.kw != nil && t.now().Sub(t.kwAt) < time.Minute {
		return append([]string{}, t.kw...)
	}
	if !have {
		var err error
		if units, err = t.fastUnits(ctx); err != nil {
			return []string{}
		}
	}
	out := []string{}
	if !t.plan.Baseline.Known() {
		out = append(out, "baseline.models_root_host is not set, so a model path an inline server block names inside its container is not mapped to a unit (host paths are)")
	}
	var missing []string
	if len(t.plan.Keep) > 0 {
		_, missing = domain.TierNeeded(units, t.plan.Keep)
	}
	for _, k := range missing {
		out = append(out, fmt.Sprintf("keep entry %s matches no unit on %s", k, t.plan.Fast.Name))
	}
	if strings.Join(out, "\n") != strings.Join(t.kw, "\n") {
		for _, w := range out {
			t.log.Warn(w)
		}
	}
	t.kw, t.kwAt = out, t.now()
	return append([]string{}, out...)
}

// usage returns when each unit was last used by a job: the end of the latest job that loaded
// it (now, while one runs), found from the jobs' history, and the stamps kept at the end of a
// job, whichever is later. A unit no job has used is not in the map.
func (t *tierer) usage(ctx context.Context, units []domain.TierUnit) map[string]time.Time {
	use := t.loadUse(ctx)
	now := t.now().UTC()
	for offset := 0; offset < maxUsageJobs; {
		jobs, total, err := t.store.ListJobs(ctx, domain.JobFilter{Limit: 200, Offset: offset})
		if err != nil {
			break
		}
		for _, j := range jobs {
			at, ok := jobUsedAt(j, now)
			if !ok {
				continue
			}
			found, _ := domain.TierNeeded(units, t.needs(j.Spec.Server))
			for _, u := range found {
				if at.After(use[u.Rel]) {
					use[u.Rel] = at
				}
			}
		}
		offset += len(jobs)
		if len(jobs) == 0 || offset >= total {
			break
		}
	}
	return use
}

// maxUsageJobs bounds how many jobs of the history are read for the last use of the units.
const maxUsageJobs = 5000

// jobUsedAt says when a job last had its models loaded: now while it is under way, the time it
// finished otherwise; a job that never started did not load them.
func jobUsedAt(j *domain.Job, now time.Time) (time.Time, bool) {
	switch {
	case j.StartedAt == nil:
		return time.Time{}, false
	case !j.State.Terminal():
		if j.State == domain.JobPending {
			return time.Time{}, false
		}
		return now, true
	case j.FinishedAt != nil:
		return j.FinishedAt.UTC(), true
	}
	return j.StartedAt.UTC(), true
}

// stamp records that the job's models are used now (when it starts and when it ends).
func (t *tierer) stamp(ctx context.Context, job *domain.Job) {
	if !t.on() {
		return
	}
	needs := t.needs(job.Spec.Server)
	if len(needs) == 0 {
		return
	}
	t.umu.Lock()
	defer t.umu.Unlock()
	all, err := t.fastUnits(ctx)
	if err != nil {
		return
	}
	units, _ := domain.TierNeeded(all, needs)
	if len(units) == 0 {
		return
	}
	use := t.loadUse(ctx)
	now := t.now().UTC()
	for _, u := range units {
		use[u.Rel] = now
	}
	if len(use) > maxModelUse {
		type kv struct {
			k string
			v time.Time
		}
		all := make([]kv, 0, len(use))
		for k, v := range use {
			all = append(all, kv{k, v})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].v.After(all[j].v) })
		use = map[string]time.Time{}
		for _, e := range all[:maxModelUse] {
			use[e.k] = e.v
		}
	}
	if b, err := json.Marshal(use); err == nil {
		_ = t.store.SetSetting(ctx, keyModelUse, string(b))
	}
}

// free reads the free bytes of a volume now; code is set when it cannot be used.
func (t *tierer) free(ctx context.Context, v domain.DiskVolume) (free int64, code, detail string) {
	got, err := t.disk.rd.Free(ctx, []string{v.Path})
	switch {
	case err == nil && len(got) == 1 && got[0].NotMounted:
		return 0, domain.CodeDiskUnavailable, domain.DiskUnavailableDetail(v.Name, v.Path)
	case err != nil || len(got) != 1 || got[0].Error != "":
		return 0, CodeDiskUnreadable, fmt.Sprintf("%s: the free space could not be read", v.Name)
	}
	return got[0].FreeBytes, "", ""
}

func gib(b int64) string { return domain.FmtGiB(float64(b) / float64(domain.GiB)) }

func floorBytes(v domain.DiskVolume) int64 { return int64(v.MinFreeGiB * float64(domain.GiB)) }

// record keeps a move on the job and in the list of recent moves, posts a notice for a move
// that was made, and logs it.
func (t *tierer) record(ctx context.Context, job *domain.Job, mv domain.ModelMove) {
	t.vmu.Lock()
	t.vUnits = nil // the units on the fast root changed: the status lists them again
	t.vmu.Unlock()
	if mv.Skipped != "" {
		t.log.Warn("model not moved", "unit", mv.Unit, "direction", mv.Direction, "reason", mv.Skipped)
	} else {
		attrs := []any{"unit", mv.Unit, "direction", mv.Direction, "bytes", mv.Bytes, "seconds", mv.Seconds, "why", mv.Why}
		if mv.CopiedBytes != nil {
			attrs = append(attrs, "copied_bytes", *mv.CopiedBytes)
		}
		t.log.Info("model moved", attrs...)
	}
	if job != nil {
		job.Run.Moves = append(job.Run.Moves, mv)
		_ = t.store.UpdateJob(ctx, job)
	}
	var recent []domain.ModelMove
	if text, ok, err := t.store.GetSetting(ctx, keyTierMoves); err == nil && ok {
		_ = json.Unmarshal([]byte(text), &recent)
	}
	recent = append(recent, mv)
	if len(recent) > maxTierMoves {
		recent = recent[len(recent)-maxTierMoves:]
	}
	if b, err := json.Marshal(recent); err == nil {
		_ = t.store.SetSetting(ctx, keyTierMoves, string(b))
	}
	if mv.Skipped != "" || t.disk.note == nil {
		return
	}
	verb := domain.MoveVerb(mv)
	body := map[string]any{"unit": mv.Unit, "direction": mv.Direction, "bytes": mv.Bytes, "seconds": mv.Seconds, "why": mv.Why}
	if mv.CopiedBytes != nil {
		body["copied_bytes"] = *mv.CopiedBytes
	}
	if mv.Peer != "" {
		body["peer"] = mv.Peer
	}
	if job != nil {
		body["job"] = job.ID
	}
	n := domain.Notification{Topic: t.disk.topic, Title: domain.SafeTitle(fmt.Sprintf("nexus model %s: %s (%s GiB)", verb, mv.Unit, gib(mv.Bytes))), Priority: 3, Body: domain.SafeBody(body)}
	if err := t.disk.note.Notify(ctx, n); err != nil {
		t.log.Warn("notification not queued", "title", n.Title, "error", err)
	}
}

// Staging is shown on the job while its models are prepared; it is the only writer of the
// job while the preparation runs (the runner waits for it).
func (t *tierer) setStaging(ctx context.Context, job *domain.Job, text, unit string, total int64) {
	if job == nil {
		return
	}
	s := job.Run.Staging
	if s == nil {
		s = &domain.Staging{Phase: "preparing", Since: t.now().UTC()}
		job.Run.Staging = s
	}
	s.Text, s.Unit, s.Total, s.Done, s.Step = text, unit, total, 0, ""
	_ = t.store.UpdateJob(ctx, job)
}

// setStep shows the phase of the move under way (copying, verifying, placing) and its total.
func (t *tierer) setStep(ctx context.Context, job *domain.Job, step string, total int64) {
	if job == nil || job.Run.Staging == nil {
		return
	}
	s := job.Run.Staging
	s.Step, s.Total, s.Done = step, total, 0
	_ = t.store.UpdateJob(ctx, job)
}

func (t *tierer) progress(ctx context.Context, job *domain.Job, done int64) {
	if s := job.Run.Staging; job != nil && s != nil {
		s.Done = done
		_ = t.store.UpdateJob(ctx, job)
	}
}

func (t *tierer) clearStaging(ctx context.Context, job *domain.Job) {
	if job != nil && job.Run.Staging != nil {
		job.Run.Staging = nil
		_ = t.store.UpdateJob(ctx, job)
	}
}

// status is the tiering part of the Disk status; nil when tiering is off.
func (t *tierer) status(ctx context.Context) *domain.TierStatus {
	if t != nil && t.view && !t.ok {
		return t.preview(ctx)
	}
	if !t.on() {
		return nil
	}
	st := &domain.TierStatus{FastRoot: t.plan.Fast.Name, ColdRoot: t.plan.Cold.Name, SettleMin: int(t.plan.Settle / time.Minute), Mounts: len(t.plan.MountCommand) > 0, Serves: append([]string{}, t.plan.Serve...), Sources: t.sourceNames(), Holds: t.heldList(), Recent: []domain.ModelMove{}, Intakes: t.intakeList()}
	if t.plan.ColdPeer != nil {
		st.ColdPeer = t.plan.ColdPeer.Peer
	}
	t.fillUnits(ctx, st)
	if text, ok, err := t.store.GetSetting(ctx, keyTierMoves); err == nil && ok {
		_ = json.Unmarshal([]byte(text), &st.Recent)
	}
	return st
}

// asFailure turns what stage returned into the job's failure and its detail, or passes a
// machine error on.
func asFailure(job *domain.Job, err error) error {
	var f *tierFailure
	if errors.As(err, &f) {
		job.Run.ErrorDetail = f.detail
		return &domain.JobFailure{Code: f.code}
	}
	return err
}

// untouched reports whether a job that failed with this code did so before its server was
// touched, so there is nothing to restore.
func untouched(code string) bool {
	switch code {
	case domain.CodeImageMissing, domain.CodeImageAbsent, domain.CodeModelMissing, domain.CodeTierFailed,
		domain.CodeDiskLow, domain.CodeDiskUnavailable, CodeDiskUnreadable:
		return true
	}
	return false
}

// guard is the disk guard of a step with tiering behind it: when the step's check fails on the
// fast volume, models are retired to cold storage until the check passes. The step is refused as
// before (disk_low) when not enough can be freed, and the detail says why.
func (t *tierer) guard(ctx context.Context, job *domain.Job, d *domain.StepDisk) (code, detail string) {
	code, detail = t.disk.guard(ctx, d)
	if code != domain.CodeDiskLow || !t.on() || d.Volume != t.plan.FastVol.Name {
		return code, detail
	}
	want := int64(math.Ceil((d.ExpectGiB + t.plan.FastVol.MinFreeGiB) * float64(domain.GiB)))
	c, why := t.retire(ctx, job, want, "for a step of job "+job.ID)
	switch c {
	case "":
		return t.disk.guard(ctx, d) // the numbers decide, as before
	case domain.CodeDiskLow:
		return domain.CodeDiskLow, detail + " (" + why + ")"
	}
	return c, why
}
