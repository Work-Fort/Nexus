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
	"time"

	"nexus/internal/domain"
)

// Tiering: the daemon moves models between the fast models disk and cold storage itself (see
// README, "Tiering"). A model is retired (copied to cold storage, checked, removed from the
// fast disk) when a step's disk check would fail, and staged (copied back, checked) before a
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
	// tierQuiet is how long a unit must be unchanged on disk before it is retired: a
	// download that is still adding files to it is not copied half done.
	tierQuiet = 10 * time.Minute
	// tierPoll is how often the progress of a copy is read.
	tierPoll = 3 * time.Second
)

// tierer is the tiering of one daemon. It is off (on() is false) unless disk.tiering is set.
type tierer struct {
	plan   domain.TierPlan
	ok     bool
	mover  domain.ModelMover
	disk   *diskWatch
	store  domain.Store
	policy *domain.Policy
	clock  func() time.Time
	log    *slog.Logger
	change *Changes
	poll   time.Duration

	// mu serializes the moves: two lanes never retire or stage at once.
	mu sync.Mutex
}

func newTierer(cfg Config, d Deps, disk *diskWatch, changes *Changes) *tierer {
	t := &tierer{mover: d.Machine, disk: disk, store: d.Store, policy: cfg.Policy, clock: cfg.Now, log: d.Log, change: changes, poll: tierPoll}
	t.plan, t.ok = cfg.Policy.Disk.Tier()
	return t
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

// needs lists the units on the fast root that the job's engine needs.
func (t *tierer) needs(spec domain.ServerSpec) []string {
	if spec.Engine == "" {
		return nil
	}
	set := t.policy.Engine(spec.Engine)
	if !t.fastEngine(set) {
		return nil
	}
	return domain.EngineModelUnits(set, spec, t.plan.Depth)
}

// pinnedStates are the states of the jobs whose models must stay: every job that has not
// ended, in either lane (a paused job holds its server, a running one its engine).
var pinnedStates = []domain.JobState{domain.JobPending, domain.JobInstalling, domain.JobRunning, domain.JobPaused, domain.JobCollecting, domain.JobRestoring}

// pinned returns the units that jobs which have not ended need. The jobs carry their engine
// state's settings (a state fills in the job's server block when the job is submitted).
func (t *tierer) pinned(ctx context.Context) (map[string]bool, error) {
	pins := map[string]bool{}
	for offset := 0; ; {
		jobs, total, err := t.store.ListJobs(ctx, domain.JobFilter{States: pinnedStates, Limit: 200, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			for _, u := range t.needs(j.Spec.Server) {
				pins[u] = true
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

// stamp records that the job's models are used now (when it starts and when it ends).
func (t *tierer) stamp(ctx context.Context, job *domain.Job) {
	if !t.on() {
		return
	}
	units := t.needs(job.Spec.Server)
	if len(units) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	use := t.loadUse(ctx)
	now := t.now().UTC()
	for _, u := range units {
		use[u] = now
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
	if mv.Skipped != "" {
		t.log.Warn("model not moved", "unit", mv.Unit, "direction", mv.Direction, "reason", mv.Skipped)
	} else {
		t.log.Info("model moved", "unit", mv.Unit, "direction", mv.Direction, "bytes", mv.Bytes, "seconds", mv.Seconds, "why", mv.Why)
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
	verb := "retired to cold storage"
	if mv.Direction == domain.MoveStage {
		verb = "staged on the fast disk"
	}
	body := map[string]any{"unit": mv.Unit, "direction": mv.Direction, "bytes": mv.Bytes, "seconds": mv.Seconds, "why": mv.Why}
	if job != nil {
		body["job"] = job.ID
	}
	n := domain.Notification{Topic: t.disk.topic, Title: domain.SafeTitle(fmt.Sprintf("nexus model %s: %s (%s GiB)", verb, mv.Unit, gib(mv.Bytes))), Priority: 3, Body: domain.SafeBody(body)}
	if err := t.disk.note.Notify(ctx, n); err != nil {
		t.log.Warn("notification not queued", "title", n.Title, "error", err)
	}
}

func (t *tierer) tmpOf(root, rel string) string { return path.Join(root, rel) + domain.TierSuffixTmp }

// dropTmp removes the unfinished copy of a unit under root, ignoring a failure (the next try
// and the start-up recovery remove it too).
func (t *tierer) dropTmp(ctx context.Context, root, rel string) {
	if err := t.mover.Remove(ctx, root, rel+domain.TierSuffixTmp); err != nil {
		t.log.Warn("an unfinished copy could not be removed", "unit", rel, "error", errText(err))
	}
}

// copyChecked copies srcRoot/rel to dstRoot/rel and checks it: the copy goes to a temporary
// name, its manifest (every file's path, size and sha256) is compared with the source's, and
// only then is it renamed to the final name. why is "" when it succeeded. progress, when not
// nil, is called with the bytes copied so far while the copy runs.
func (t *tierer) copyChecked(ctx context.Context, srcRoot, dstRoot, rel string, total int64, progress func(done int64)) (why string, err error) {
	stop := t.watchCopy(ctx, t.tmpOf(dstRoot, rel), total, progress)
	cerr := t.mover.Copy(ctx, srcRoot, dstRoot, rel)
	stop()
	if cerr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, dstRoot, rel)
		return "the copy failed: " + errText(cerr), nil
	}
	want, err := t.mover.Manifest(ctx, path.Join(srcRoot, rel))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, dstRoot, rel)
		return "the source could not be read for the check: " + errText(err), nil
	}
	got, err := t.mover.Manifest(ctx, t.tmpOf(dstRoot, rel))
	if err != nil || got != want {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, dstRoot, rel)
		if err != nil {
			return "the copy could not be read for the check: " + errText(err), nil
		}
		return "the copy does not match the original (path, size and sha256 of every file)", nil
	}
	if err := t.mover.Rename(ctx, t.tmpOf(dstRoot, rel), path.Join(dstRoot, rel)); err != nil {
		t.dropTmp(ctx, dstRoot, rel)
		return "the copy could not be put in place: " + errText(err), nil
	}
	return "", nil
}

// watchCopy reads the size of the temporary copy every poll and passes it to progress until
// the returned stop is called, which waits for the last call.
func (t *tierer) watchCopy(ctx context.Context, tmp string, total int64, progress func(done int64)) (stop func()) {
	if progress == nil {
		return func() {}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(t.poll)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				if n, err := t.mover.Size(ctx, tmp); err == nil {
					progress(min(n, total))
				}
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done); wg.Wait() }) }
}

// retire moves units from the fast root to cold storage, least recently used first and never
// one that a job which has not ended needs, until the fast volume has want bytes free. The
// code is "" when it has; else it is the error code of the step or job that asked, with the
// detail (names, no paths).
func (t *tierer) retire(ctx context.Context, job *domain.Job, want int64, why string) (code, detail string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.clearStaging(ctx, job)
	return t.retireLocked(ctx, job, want, why, nil)
}

// retireLocked is retire with mu held. keep names units that must stay (the one being staged).
func (t *tierer) retireLocked(ctx context.Context, job *domain.Job, want int64, why string, keep map[string]bool) (code, detail string) {
	p := t.plan
	free, code, detail := t.free(ctx, p.FastVol)
	if code != "" || free >= want {
		return code, detail
	}
	// the cold disk must be there before anything is moved to it
	if _, code, detail := t.free(ctx, p.ColdVol); code != "" {
		return code, detail
	}
	entries, err := t.mover.Units(ctx, p.Fast.Path, p.Depth)
	if err != nil {
		return CodeDiskUnreadable, "the models on the fast disk could not be listed: " + errText(err)
	}
	coldEntries, err := t.mover.Units(ctx, p.Cold.Path, p.Depth)
	if err != nil {
		return CodeDiskUnreadable, "the models in cold storage could not be listed: " + errText(err)
	}
	cold := map[string]domain.TierEntry{}
	for _, e := range coldEntries {
		cold[e.Rel] = e
	}
	pins, err := t.pinned(ctx)
	if err != nil {
		return CodeDiskUnreadable, "the queue could not be read: " + errText(err)
	}
	for u := range keep {
		pins[u] = true
	}
	cands := domain.TierCandidates(entries, pins, t.loadUse(ctx))
	nPinned := 0
	for _, e := range entries {
		if pins[e.Rel] {
			nPinned++
		}
	}
	var moved, skipped []string
	recent := 0
	for _, c := range cands {
		if ctx.Err() != nil {
			return CodeDiskUnreadable, "stopped"
		}
		if t.now().Sub(c.Mtime) < tierQuiet {
			recent++
			continue
		}
		_, inCold := cold[c.Rel]
		t.setStaging(ctx, job, "retiring "+c.Rel+" to cold storage", c.Rel, c.Bytes)
		mv := t.retireOne(ctx, c, inCold, why, func(done int64) { t.progress(ctx, job, done) })
		t.record(ctx, job, mv)
		if mv.Skipped != "" {
			skipped = append(skipped, c.Rel+" ("+mv.Skipped+")")
			continue
		}
		moved = append(moved, c.Rel)
		if free, code, detail = t.free(ctx, p.FastVol); code != "" || free >= want {
			return code, detail
		}
	}
	free, _, _ = t.free(ctx, p.FastVol)
	parts := []string{fmt.Sprintf("could not free enough on %s: %s GiB free, %s GiB needed", p.FastVol.Name, gib(free), gib(want))}
	if len(moved) > 0 {
		parts = append(parts, "retired "+strings.Join(moved, ", "))
	}
	if nPinned > 0 {
		parts = append(parts, fmt.Sprintf("%d needed by queued jobs", nPinned))
	}
	if recent > 0 {
		parts = append(parts, fmt.Sprintf("%d changed in the last %d minutes", recent, int(tierQuiet/time.Minute)))
	}
	if len(skipped) > 0 {
		parts = append(parts, "not moved: "+strings.Join(skipped, "; "))
	}
	return domain.CodeDiskLow, strings.Join(parts, "; ")
}

// retireOne moves one unit to cold storage and says what happened in the move it returns:
// Skipped is set when the unit stayed where it was. When cold storage has the unit already,
// it is removed from the fast disk only if its manifest equals the fast one; a different copy
// in cold storage is never replaced.
func (t *tierer) retireOne(ctx context.Context, c domain.TierEntry, inCold bool, why string, progress func(int64)) domain.ModelMove {
	p := t.plan
	began := t.now()
	mv := domain.ModelMove{Unit: c.Rel, Direction: domain.MoveRetire, Bytes: c.Bytes, At: began.UTC(), Why: why}
	skip := func(s string) domain.ModelMove { mv.Skipped = s; return mv }
	if inCold {
		want, err := t.mover.Manifest(ctx, path.Join(p.Fast.Path, c.Rel))
		if err != nil {
			return skip("the fast copy could not be read: " + errText(err))
		}
		got, err := t.mover.Manifest(ctx, path.Join(p.Cold.Path, c.Rel))
		if err != nil || got != want {
			return skip("cold storage has a different copy of it, which is never replaced")
		}
	} else {
		cf, code, detail := t.free(ctx, p.ColdVol)
		if code != "" {
			return skip(detail)
		}
		if cf-c.Bytes < floorBytes(p.ColdVol) {
			return skip(fmt.Sprintf("cold storage would be left with %s GiB, below its %s GiB minimum", gib(cf-c.Bytes), domain.FmtGiB(p.ColdVol.MinFreeGiB)))
		}
		reason, err := t.copyChecked(ctx, p.Fast.Path, p.Cold.Path, c.Rel, c.Bytes, progress)
		if err != nil {
			return skip("stopped")
		}
		if reason != "" {
			return skip(reason)
		}
	}
	// the original goes in two steps, so that a stop between them leaves it on both disks and
	// never on neither: it is renamed, then removed (start-up finishes a removal that did not)
	gone := path.Join(p.Fast.Path, c.Rel)
	if err := t.mover.Rename(ctx, gone, gone+domain.TierSuffixDel); err != nil {
		return skip("it could not be taken off the fast disk: " + errText(err))
	}
	if err := t.mover.Remove(ctx, p.Fast.Path, c.Rel+domain.TierSuffixDel); err != nil {
		return skip("it is in cold storage but could not be removed from the fast disk: " + errText(err))
	}
	mv.Seconds = t.now().Sub(began).Seconds()
	return mv
}

// tierFailure is a failure of the preparation of a job: the job's error code and detail.
type tierFailure struct{ code, detail string }

func (f *tierFailure) Error() string { return f.code + ": " + f.detail }

// stage makes sure the models the job's engine needs are on the fast disk before the job's
// server is touched. A model that is in cold storage is copied back (retiring others when the
// fast disk lacks the room); a model that is nowhere fails the job with model_missing. It
// returns a *tierFailure for a job that must fail, any other error for a machine that did not
// answer.
func (t *tierer) stage(ctx context.Context, job *domain.Job) error {
	if !t.on() {
		return nil
	}
	units := t.needs(job.Spec.Server)
	if len(units) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.clearStaging(ctx, job)
	p := t.plan
	t.setStaging(ctx, job, "checking the models", "", 0)
	onFast, err := t.mover.Units(ctx, p.Fast.Path, p.Depth)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, e := range onFast {
		have[e.Rel] = true
	}
	var missing []string
	for _, u := range units {
		if !have[u] {
			missing = append(missing, u)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if _, code, detail := t.free(ctx, p.ColdVol); code != "" && code != CodeDiskUnreadable {
		return &tierFailure{code, detail}
	}
	onCold, err := t.mover.Units(ctx, p.Cold.Path, p.Depth)
	if err != nil {
		return err
	}
	size := map[string]int64{}
	for _, e := range onCold {
		size[e.Rel] = e.Bytes
	}
	var nowhere []string
	for _, u := range missing {
		if _, ok := size[u]; !ok {
			nowhere = append(nowhere, u)
		}
	}
	if len(nowhere) > 0 {
		return &tierFailure{domain.CodeModelMissing, "not on the fast disk and not in cold storage: " + strings.Join(nowhere, ", ")}
	}
	keep := map[string]bool{}
	for _, u := range units {
		keep[u] = true
	}
	for _, u := range missing {
		if cur, err := t.store.GetJob(ctx, job.ID); err == nil && cur.CancelRequested {
			return &domain.JobFailure{Code: domain.CodeCancelled}
		}
		need := size[u] + floorBytes(p.FastVol)
		if free, code, detail := t.free(ctx, p.FastVol); code != "" {
			return &tierFailure{code, detail}
		} else if free < need {
			t.setStaging(ctx, job, "making room for "+u, u, 0)
			if code, detail := t.retireLocked(ctx, job, need, "to stage "+u+" for job "+job.ID, keep); code != "" {
				return &tierFailure{code, fmt.Sprintf("%s needs %s GiB on the fast disk: %s", u, gib(size[u]), detail)}
			}
		}
		began := t.now()
		t.setStaging(ctx, job, "staging "+u+" from cold storage", u, size[u])
		reason, err := t.copyChecked(ctx, p.Cold.Path, p.Fast.Path, u, size[u], func(done int64) { t.progress(ctx, job, done) })
		if err != nil {
			return err
		}
		mv := domain.ModelMove{Unit: u, Direction: domain.MoveStage, Bytes: size[u], At: began.UTC(), Seconds: t.now().Sub(began).Seconds(), Why: "needed by job " + job.ID}
		if reason != "" {
			mv.Skipped = reason
			t.record(ctx, job, mv)
			return &tierFailure{domain.CodeTierFailed, u + ": " + reason}
		}
		t.record(ctx, job, mv)
	}
	return nil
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
	s.Text, s.Unit, s.Total, s.Done = text, unit, total, 0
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

// recover resolves what a stop in the middle of a move left, before the queue starts: an
// unfinished copy (a temporary name) is removed; a removal that was begun (a .nexus-del
// name on the fast root) is finished when cold storage has the model, and undone when it does
// not.
func (t *tierer) recover(ctx context.Context) {
	if !t.on() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.plan
	fast, err := t.mover.Units(ctx, p.Fast.Path, p.Depth)
	if err != nil {
		t.log.Warn("tiering recovery: the fast disk could not be listed", "error", errText(err))
		return
	}
	var cold []domain.TierEntry
	coldOK := false
	if _, code, _ := t.free(ctx, p.ColdVol); code == "" {
		if cold, err = t.mover.Units(ctx, p.Cold.Path, p.Depth); err == nil {
			coldOK = true
		}
	}
	has := func(es []domain.TierEntry, rel string) bool {
		for _, e := range es {
			if e.Rel == rel {
				return true
			}
		}
		return false
	}
	drop := func(root, rel string) {
		if err := t.mover.Remove(ctx, root, rel); err != nil {
			t.log.Warn("tiering recovery: could not remove", "entry", rel, "error", errText(err))
		}
	}
	for _, side := range []struct {
		root    string
		entries []domain.TierEntry
		ok      bool
	}{{p.Fast.Path, fast, true}, {p.Cold.Path, cold, coldOK}} {
		for _, e := range side.entries {
			unit, kind, left := domain.TierLeftover(e.Rel)
			switch {
			case !left || !side.ok:
			case kind == domain.TierSuffixTmp:
				t.log.Warn("tiering recovery: removing an unfinished copy", "entry", e.Rel, "root", side.root)
				drop(side.root, e.Rel)
			case side.root == p.Fast.Path && coldOK && has(cold, unit):
				t.log.Warn("tiering recovery: finishing a removal; cold storage has the model", "unit", unit)
				drop(side.root, e.Rel)
			case side.root == p.Fast.Path && coldOK && !has(fast, unit):
				t.log.Warn("tiering recovery: putting back a model whose removal was begun but is not in cold storage", "unit", unit)
				if err := t.mover.Rename(ctx, path.Join(side.root, e.Rel), path.Join(side.root, unit)); err != nil {
					t.log.Warn("tiering recovery: could not put it back", "unit", unit, "error", errText(err))
				}
			case side.root == p.Fast.Path:
				t.log.Warn("tiering recovery: left alone, the cold side is not known or both sides have the model", "entry", e.Rel)
			}
		}
	}
}

// status is the tiering part of the Disk status; nil when tiering is off.
func (t *tierer) status(ctx context.Context) *domain.TierStatus {
	if !t.on() {
		return nil
	}
	st := &domain.TierStatus{FastRoot: t.plan.Fast.Name, ColdRoot: t.plan.Cold.Name, UnitDepth: t.plan.Depth, Recent: []domain.ModelMove{}}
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
