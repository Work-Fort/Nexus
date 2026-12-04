package service

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"nexus/internal/domain"
)

func sumsByRel(sums []domain.TierSum) map[string]domain.TierSum {
	m := make(map[string]domain.TierSum, len(sums))
	for _, s := range sums {
		m[s.Rel] = s
	}
	return m
}

func filesByRel(files []domain.TierFile) map[string]domain.TierFile {
	m := make(map[string]domain.TierFile, len(files))
	for _, f := range files {
		m[f.Rel] = f
	}
	return m
}

// unitDirs lists the directories that hold a unit's files, the model folder first (relative to
// the root): the ones that may carry the no-copy-on-write attribute.
func unitDirs(u domain.TierUnit) []string {
	set := map[string]bool{}
	for _, f := range u.Files {
		for d := path.Dir(f); d != "."; d = path.Dir(d) {
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// dropTmp removes the unfinished copies of rels under root, ignoring a failure (the next try
// and the start-up recovery remove them too).
func (t *tierer) dropTmp(ctx context.Context, root string, rels []string) {
	for _, r := range rels {
		if err := t.mover.Remove(ctx, root, r+domain.TierSuffixTmp); err != nil {
			t.log.Warn("an unfinished copy could not be removed", "file", r, "error", errText(err))
		}
	}
}

// place checks the temporary copies of rels under root against want (the sums of the originals:
// made while the original was read, or taken from the manifest; never from the copy tool) and
// only then renames them to their final names. A final name that exists already is accepted when
// it has the same sums. why is "" when it succeeded.
func (t *tierer) place(ctx context.Context, root string, rels []string, want map[string]domain.TierSum) (why string, err error) {
	tmps := make([]string, len(rels))
	for i, r := range rels {
		tmps[i] = r + domain.TierSuffixTmp
	}
	got, serr := t.mover.Sums(ctx, root, tmps)
	if serr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, root, rels)
		return "the copy could not be read for the check: " + errText(serr), nil
	}
	have := sumsByRel(got)
	for _, r := range rels {
		if w, ok := want[r]; !ok || !have[r+domain.TierSuffixTmp].Same(w) {
			t.dropTmp(ctx, root, rels)
			return "the copy does not match the original (size and sha256 of every file): " + r, nil
		}
	}
	for i, r := range rels {
		final := path.Join(root, r)
		if rerr := t.mover.Rename(ctx, final+domain.TierSuffixTmp, final); rerr != nil {
			if ex, e := t.mover.Sums(ctx, root, []string{r}); e == nil && len(ex) == 1 && ex[0].Same(want[r]) {
				t.dropTmp(ctx, root, []string{r})
				continue
			}
			t.dropTmp(ctx, root, rels[i:])
			return "the copy could not be put in place: " + errText(rerr), nil
		}
	}
	return "", nil
}

// stallGuard says when a copy has stopped: the bytes it measures stay the same for a whole
// stall time. It takes the time as an argument, so a test moves a clock instead of waiting.
type stallGuard struct {
	after   time.Duration
	bytes   int64
	since   time.Time
	started bool
}

func (g *stallGuard) observe(now time.Time, n int64) (stalled bool) {
	if !g.started || n != g.bytes {
		g.started, g.bytes, g.since = true, n, now
		return false
	}
	return now.Sub(g.since) >= g.after
}

// tmpBytes measures the temporary copies of rels under root.
func (t *tierer) tmpBytes(root string, rels []string) func(context.Context) (int64, error) {
	return func(ctx context.Context) (int64, error) { return t.mover.TmpBytes(ctx, root, rels) }
}

// watchCopy reads measure every poll and passes it to progress (when there is one) until the
// returned stop is called, which waits for the last call. With a guard, a measure that stays the
// same for the guard's stall time calls onStall (which kills the copy).
func (t *tierer) watchCopy(ctx context.Context, measure func(context.Context) (int64, error), total int64, progress func(done int64), guard *stallGuard, onStall func()) (stop func()) {
	if progress == nil && guard == nil {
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
				n, err := measure(ctx)
				if err != nil {
					continue
				}
				if progress != nil {
					progress(min(n, total))
				}
				if guard != nil && guard.observe(t.now(), n) {
					onStall()
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done); wg.Wait() }) }
}

// retire moves units from the fast root to cold storage, least recently used first and never
// one that a job which has not ended needs or that a file was changed in lately, until the fast
// volume has want bytes free. The code is "" when it has; else it is the error code of the step
// or job that asked, with the detail (names, no paths).
func (t *tierer) retire(ctx context.Context, job *domain.Job, want int64, why string) (code, detail string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.clearStaging(ctx, job)
	return t.retireLocked(ctx, job, want, why, nil)
}

// retireLocked is retire with mu held. keep names units that must stay (the ones being staged).
func (t *tierer) retireLocked(ctx context.Context, job *domain.Job, want int64, why string, keep map[string]bool) (code, detail string) {
	p := t.plan
	free, code, detail := t.free(ctx, p.FastVol)
	if code != "" || free >= want {
		return code, detail
	}
	// cold storage must be there (mounted, by the mount command if there is one) before
	// anything is moved to it, and nothing leaves the fast disk without it
	if code, detail := t.cold.Ready(ctx); code != "" {
		return code, detail
	}
	fastFiles, err := t.mover.Files(ctx, p.Fast.Path)
	if err != nil {
		return CodeDiskUnreadable, "the models on the fast disk could not be listed: " + errText(err)
	}
	coldFiles, err := t.mover.Files(ctx, p.Cold.Path)
	if err != nil {
		return CodeDiskUnreadable, "the models in cold storage could not be listed: " + errText(err)
	}
	fast, cold := filesByRel(fastFiles), filesByRel(coldFiles)
	units := domain.TierUnits(fastFiles)
	pins, err := t.pinned(ctx, units)
	if err != nil {
		return CodeDiskUnreadable, "the queue could not be read: " + errText(err)
	}
	for u := range keep {
		pins[u] = true
	}
	// the paths disk.tiering.keep names (the baseline's models) are pinned like a job's needs
	for u := range t.heldFast() { // a peer is copying it
		pins[u] = true
	}
	held, _ := domain.TierNeeded(units, p.Keep)
	for _, u := range held {
		pins[u.Rel] = true
	}
	cands, recent := domain.TierCandidates(units, pins, t.usage(ctx, units), t.now(), p.Settle)
	nPinned := 0
	for _, u := range units {
		if pins[u.Rel] {
			nPinned++
		}
	}
	var moved, skipped []string
	for _, c := range cands {
		if ctx.Err() != nil {
			return CodeDiskUnreadable, "stopped"
		}
		t.setStaging(ctx, job, "retiring "+c.Rel+" to cold storage", c.Rel, c.Bytes)
		mv := t.retireOne(ctx, c, fast, cold, why, func(done int64) { t.progress(ctx, job, done) })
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
		parts = append(parts, fmt.Sprintf("%d with a file changed in the last %d minutes", recent, int(p.Settle/time.Minute)))
	}
	if len(skipped) > 0 {
		parts = append(parts, "not moved: "+strings.Join(skipped, "; "))
	}
	return domain.CodeDiskLow, strings.Join(parts, "; ")
}

// retireOne moves one unit to cold storage and says what happened in the move it returns:
// Skipped is set when the unit stayed where it was. What is in cold storage already is compared
// with the fast copy and never replaced; what is not is copied (hashed while it is read, once),
// checked against those sums, put in place, and recorded in the manifest, all before the
// original goes. The original goes in two steps, so that a stop between them leaves it on both
// disks and never on neither: each file is renamed, then removed (start-up finishes a removal
// that did not).
func (t *tierer) retireOne(ctx context.Context, u domain.TierUnit, fast, cold map[string]domain.TierFile, why string, progress func(int64)) domain.ModelMove {
	p := t.plan
	began := t.now()
	mv := domain.ModelMove{Unit: u.Rel, Direction: domain.MoveRetire, Bytes: u.Bytes, At: began.UTC(), Why: why}
	skip := func(s string) domain.ModelMove { mv.Skipped = s; return mv }
	const differs = "cold storage has a different copy of it, which is never replaced"

	store := t.cold.manifests()
	man, err := store.Read(ctx, u.Model())
	if err != nil {
		return skip("its manifest in cold storage cannot be read, so it is left alone: " + errText(err))
	}
	if man == nil {
		man = domain.NewManifest(u.Model())
	}
	var present, absent []string
	var absentBytes int64
	for _, r := range u.Files {
		if cf, ok := cold[r]; ok {
			if cf.Size != fast[r].Size || cf.Link != fast[r].Link {
				return skip(differs)
			}
			present = append(present, r)
		} else {
			absent = append(absent, r)
			absentBytes += fast[r].Size
		}
	}
	var sums []domain.TierSum
	if len(present) > 0 {
		// the fast copy is read for its sums; cold storage's files are taken from the manifest
		// when their sizes match it, and read when they do not
		fs, err := t.mover.Sums(ctx, p.Fast.Path, present)
		if err != nil {
			return skip("the fast copy could not be read: " + errText(err))
		}
		want := map[string]domain.TierSum{}
		var unknown []string
		for _, r := range present {
			_, within := domain.ManifestPath(r)
			if ms, ok := man.Sum(within, r); ok && (ms.Link != "" || ms.Size == cold[r].Size) {
				want[r] = ms
			} else {
				unknown = append(unknown, r)
			}
		}
		if len(unknown) > 0 {
			cs, err := t.mover.Sums(ctx, p.Cold.Path, unknown)
			if err != nil {
				return skip("cold storage's copy could not be read: " + errText(err))
			}
			for _, s := range cs {
				want[s.Rel] = s
			}
		}
		for _, f := range fs {
			if !f.Same(want[f.Rel]) {
				return skip(differs)
			}
		}
		sums = append(sums, fs...)
	}
	if len(absent) > 0 {
		cf, code, detail := t.free(ctx, p.ColdVol)
		if code != "" {
			return skip(detail)
		}
		if cf-absentBytes < floorBytes(p.ColdVol) {
			return skip(fmt.Sprintf("cold storage would be left with %s GiB, below its %s GiB minimum", gib(cf-absentBytes), domain.FmtGiB(p.ColdVol.MinFreeGiB)))
		}
		stop := t.watchCopy(ctx, t.tmpBytes(p.Cold.Path, absent), absentBytes, progress, nil, nil)
		got, cerr := t.mover.Copy(ctx, domain.CopyRequest{SrcRoot: p.Fast.Path, DstRoot: p.Cold.Path, Rels: absent, Hash: true})
		stop()
		if cerr != nil {
			if ctx.Err() != nil {
				return skip("stopped")
			}
			t.dropTmp(ctx, p.Cold.Path, absent)
			return skip("the copy failed: " + errText(cerr))
		}
		reason, err := t.place(ctx, p.Cold.Path, absent, sumsByRel(got))
		if err != nil {
			return skip("stopped")
		}
		if reason != "" {
			return skip(reason)
		}
		sums = append(sums, got...)
	}
	// which directories have the no-copy-on-write attribute is kept with the sums
	nocow, _ := t.mover.NoCowDirs(ctx, p.Fast.Path, unitDirs(u))
	man.Apply(u, sums, nocow)
	if err := store.Write(ctx, man); err != nil {
		return skip("it is in cold storage but its manifest could not be written: " + errText(err))
	}
	var renamed []string
	for _, r := range u.Files {
		gone := path.Join(p.Fast.Path, r)
		if err := t.mover.Rename(ctx, gone, gone+domain.TierSuffixDel); err != nil {
			for _, x := range renamed {
				_ = t.mover.Rename(ctx, x+domain.TierSuffixDel, x)
			}
			return skip("it could not be taken off the fast disk: " + errText(err))
		}
		renamed = append(renamed, gone)
	}
	for _, r := range u.Files {
		if err := t.mover.Remove(ctx, p.Fast.Path, r+domain.TierSuffixDel); err != nil {
			return skip("it is in cold storage but could not be removed from the fast disk: " + errText(err))
		}
	}
	mv.Seconds = t.now().Sub(began).Seconds()
	return mv
}

// tierFailure is a failure of the preparation of a job: the job's error code and detail.
type tierFailure struct{ code, detail string }

func (f *tierFailure) Error() string { return f.code + ": " + f.detail }

// stage makes sure the models the job's engine needs are on the fast disk before the job's
// server is touched. A model that is in cold storage is copied back (retiring others when the
// fast disk lacks the room); a model that is nowhere fails the job with model_missing, one whose
// cold storage is not mounted with disk_unavailable. It returns a *tierFailure for a job that
// must fail, any other error for a machine that did not answer.
func (t *tierer) stage(ctx context.Context, job *domain.Job) error {
	if !t.on() {
		return nil
	}
	needs := t.needs(job.Spec.Server)
	if len(needs) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.clearStaging(ctx, job)
	p := t.plan
	t.setStaging(ctx, job, "checking the models", "", 0)
	onFast, err := t.fastUnits(ctx)
	if err != nil {
		return err
	}
	have, missing := domain.TierNeeded(onFast, needs)
	if len(missing) == 0 {
		return nil
	}
	// every source that has a missing unit, in order: this machine's cold storage first, then
	// the peers; a source that cannot be asked is noted, and decides the code when no other has it
	type offer struct {
		src  tierSource
		unit domain.TierUnit
	}
	offers := map[string][]offer{}
	var order []string
	var down []string
	downCode := ""
	left := missing
	for i, src := range t.sources() {
		if code, detail := src.Ready(ctx); code != "" && code != CodeDiskUnreadable {
			down = append(down, src.Name()+": "+detail)
			if downCode == "" {
				downCode = code
			}
			continue
		}
		onSrc, err := src.Units(ctx)
		if err != nil {
			if i == 0 {
				return err
			}
			down = append(down, src.Name()+": "+errText(err))
			continue
		}
		found, nowhere := domain.TierNeeded(onSrc, missing)
		for _, u := range found {
			if _, seen := offers[u.Rel]; !seen {
				order = append(order, u.Rel)
			}
			offers[u.Rel] = append(offers[u.Rel], offer{src, u})
		}
		left = intersect(left, nowhere)
	}
	if len(left) > 0 {
		if downCode != "" {
			return &tierFailure{downCode, "not on the fast disk: " + strings.Join(left, ", ") + "; " + strings.Join(down, "; ")}
		}
		return &tierFailure{domain.CodeModelMissing, "not on the fast disk and not in cold storage: " + strings.Join(left, ", ")}
	}
	var stage []domain.TierUnit
	for _, rel := range order {
		stage = append(stage, offers[rel][0].unit)
	}
	keep := map[string]bool{}
	for _, u := range have {
		keep[u.Rel] = true
	}
	for _, u := range stage {
		keep[u.Rel] = true
	}
	for _, u := range stage {
		if cur, err := t.store.GetJob(ctx, job.ID); err == nil && cur.CancelRequested {
			return &domain.JobFailure{Code: domain.CodeCancelled}
		}
		need := u.Bytes + floorBytes(p.FastVol)
		if free, code, detail := t.free(ctx, p.FastVol); code != "" {
			return &tierFailure{code, detail}
		} else if free < need {
			t.setStaging(ctx, job, "making room for "+u.Rel, u.Rel, 0)
			if code, detail := t.retireLocked(ctx, job, need, "to stage "+u.Rel+" for job "+job.ID, keep); code != "" {
				return &tierFailure{code, fmt.Sprintf("%s needs %s GiB on the fast disk: %s", u.Rel, gib(u.Bytes), detail)}
			}
		}
		began := t.now()
		reason, from := "", ""
		var reasons []string
		for _, o := range offers[u.Rel] {
			t.setStaging(ctx, job, "staging "+u.Rel+" from "+o.src.Name(), u.Rel, o.unit.Bytes)
			r, err := t.stageOne(ctx, o.src, o.unit, func(done int64) { t.progress(ctx, job, done) })
			if err != nil {
				return err
			}
			if r == "" {
				reasons, from = nil, o.src.Name()
				break
			}
			reasons = append(reasons, o.src.Name()+": "+r)
		}
		reason = strings.Join(reasons, "; ")
		why := "needed by job " + job.ID
		if from != "" && from != t.cold.Name() {
			why += " (from " + from + ")"
		}
		mv := domain.ModelMove{Unit: u.Rel, Direction: domain.MoveStage, Bytes: u.Bytes, At: began.UTC(), Seconds: t.now().Sub(began).Seconds(), Why: why}
		if reason != "" {
			mv.Skipped = reason
			t.record(ctx, job, mv)
			return &tierFailure{domain.CodeTierFailed, u.Rel + ": " + reason}
		}
		t.record(ctx, job, mv)
	}
	return nil
}

// stageOne copies one unit from the source to the fast root and checks it. The sums to check
// against are the manifest's when it has every file at the size the source has (the source is
// then read once, by the copy); otherwise they are made while the source is read (a peer
// source reads them on the peer). Directories the manifest says are no-copy-on-write are made
// and marked before data goes in. why is "" when it succeeded.
func (t *tierer) stageOne(ctx context.Context, src tierSource, u domain.TierUnit, progress func(int64)) (why string, err error) {
	p := t.plan
	man, merr := src.Manifest(ctx, u.Model())
	if merr != nil {
		t.log.Warn("the manifest is not used", "unit", u.Rel, "error", errText(merr))
		man = nil
	}
	want := map[string]domain.TierSum{}
	trusted := man != nil
	if trusted {
		for _, r := range u.Files {
			_, within := domain.ManifestPath(r)
			ms, ok := man.Sum(within, r)
			if !ok || (ms.Link == "" && ms.Size != u.Sizes[r]) {
				trusted = false
				break
			}
			want[r] = ms
		}
	}
	var nocow []string
	if man != nil {
		nocow = man.NoCowDirs(u)
	}
	got, cerr := src.Fetch(ctx, u, u.Files, p.Fast.Path, nocow, !trusted, progress)
	if cerr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, p.Fast.Path, u.Files)
		return "the copy failed: " + errText(cerr), nil
	}
	if !trusted {
		want = sumsByRel(got)
	}
	return t.place(ctx, p.Fast.Path, u.Files, want)
}

// intersect keeps the entries of a that are also in b.
func intersect(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if in[x] {
			out = append(out, x)
		}
	}
	return out
}

// recover resolves what a stop in the middle of a move left, before the queue starts: an
// unfinished copy (a temporary name) is removed; a removal that was begun (a .nexus-del name
// on the fast root) is finished when cold storage has the file, and undone when it does not; the
// staging directory a peer's copy command wrote into (hidden, so never a unit) is removed.
func (t *tierer) recover(ctx context.Context) {
	if !t.on() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.plan
	fast, err := t.mover.Files(ctx, p.Fast.Path)
	if err != nil {
		t.log.Warn("tiering recovery: the fast disk could not be listed", "error", errText(err))
		return
	}
	var cold []domain.TierFile
	coldOK := false
	// cold storage is only looked at: recovery never runs the mount command
	if _, code, _ := t.free(ctx, p.ColdVol); code == "" {
		if cold, err = t.mover.Files(ctx, p.Cold.Path); err == nil {
			coldOK = true
		}
	}
	fastBy, coldBy := filesByRel(fast), filesByRel(cold)
	drop := func(root, rel string) {
		if err := t.mover.Remove(ctx, root, rel); err != nil {
			t.log.Warn("tiering recovery: could not remove", "entry", rel, "error", errText(err))
		}
	}
	// no copy runs before the queue starts, so whatever is in the staging directory is left over
	if n, err := t.mover.DirBytes(ctx, path.Join(p.Fast.Path, stageDir)); err == nil && n > 0 {
		t.log.Warn("tiering recovery: removing what an unfinished copy from a peer left", "entry", stageDir, "bytes", n)
		drop(p.Fast.Path, stageDir)
	}
	for _, side := range []struct {
		root  string
		files []domain.TierFile
		ok    bool
	}{{p.Fast.Path, fast, true}, {p.Cold.Path, cold, coldOK}} {
		for _, f := range domain.TierLeftovers(side.files) {
			unit, kind, _ := domain.TierLeftover(f.Rel)
			switch {
			case !side.ok:
			case kind == domain.TierSuffixTmp:
				t.log.Warn("tiering recovery: removing an unfinished copy", "entry", f.Rel, "root", side.root)
				drop(side.root, f.Rel)
			case side.root != p.Fast.Path:
			case coldOK && coldBy[unit].Rel != "":
				t.log.Warn("tiering recovery: finishing a removal; cold storage has the file", "file", unit)
				drop(side.root, f.Rel)
			case coldOK && fastBy[unit].Rel == "":
				t.log.Warn("tiering recovery: putting back a file whose removal was begun but is not in cold storage", "file", unit)
				if err := t.mover.Rename(ctx, path.Join(side.root, f.Rel), path.Join(side.root, unit)); err != nil {
					t.log.Warn("tiering recovery: could not put it back", "file", unit, "error", errText(err))
				}
			default:
				t.log.Warn("tiering recovery: left alone, the cold side is not known or both sides have the file", "entry", f.Rel)
			}
		}
	}
}
