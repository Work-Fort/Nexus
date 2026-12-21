package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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
func (t *tierer) place(ctx context.Context, root string, rels []string, want map[string]domain.TierSum, progress func(int64)) (why string, err error) {
	tmps := make([]string, len(rels))
	var total int64
	for i, r := range rels {
		tmps[i] = r + domain.TierSuffixTmp
		total += want[r].Size
	}
	got, serr := t.checkSums(ctx, root, tmps, total, progress)
	if serr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		t.dropTmp(ctx, root, rels)
		if errors.Is(serr, errSatisfied) {
			return errSatisfied.Error() + ", so the check was stopped", nil
		}
		return "the copy could not be read for the check: " + errText(serr), nil
	}
	hooksOf(ctx).setStep(domain.StepPlacing, 0)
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

// Why a local copy or check was stopped.
var (
	errCopyStalled  = errors.New("the copy stalled: the temporary copy stopped growing")
	errCheckStalled = errors.New("the check stalled: it read nothing for the stall time")
	errTooSlow      = errors.New("it ran past its limit (the unit's bytes at disk.tiering.min_mib_s)")
	errSatisfied    = errors.New("the fast disk reached its free-space target while it was moved")
)

// moveHooks are what the move of one unit tells and asks the retire or stage it is part of:
// step is told each phase (copying, verifying, placing) and its total bytes; enough, when set,
// says the retire's target is met, which stops a copy or check under way.
type moveHooks struct {
	step   func(step string, total int64)
	enough func(ctx context.Context) bool
}

type hooksKey struct{}

func withHooks(ctx context.Context, h moveHooks) context.Context {
	return context.WithValue(ctx, hooksKey{}, h)
}

func hooksOf(ctx context.Context) moveHooks {
	h, _ := ctx.Value(hooksKey{}).(moveHooks)
	return h
}

func (h moveHooks) setStep(step string, total int64) {
	if h.step != nil {
		h.step(step, total)
	}
}

// guarded runs op (a local copy or check of bytes) under the stall guard on measure, a limit
// from the bytes (TierPlan.MoveLimit) and, when the hooks of ctx have enough, a stop when the
// retire's target is met. The error is why it was stopped (errCopyStalled or stalled, errTooSlow,
// errSatisfied) when it was, op's own otherwise.
func guarded[T any](t *tierer, ctx context.Context, bytes int64, measure func(context.Context) (int64, error), progress func(int64), stalled error, op func(context.Context) (T, error)) (T, error) {
	cctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	lctx, lcancel := context.WithTimeoutCause(cctx, t.plan.MoveLimit(bytes), errTooSlow)
	defer lcancel()
	if enough := hooksOf(ctx).enough; enough != nil {
		inner := measure
		measure = func(c context.Context) (int64, error) {
			if enough(c) {
				cancel(errSatisfied)
			}
			return inner(c)
		}
	}
	stop := t.watchCopy(lctx, measure, bytes, progress, &stallGuard{after: t.plan.StallAfter()}, func() { cancel(stalled) })
	out, err := op(lctx)
	stop()
	if err != nil && ctx.Err() == nil {
		if cause := context.Cause(lctx); cause != nil {
			var zero T
			return zero, cause
		}
	}
	return out, err
}

// verifyMark names the hidden file under a root in which a check keeps how far it has read;
// verifySeq makes each check's its own (an intake may check in the cold root beside a retire).
const verifyMark = ".nexus-verify-"

var verifySeq atomic.Int64

// checkSums reads rels under root (bytes in all) for their sums, telling progress the bytes read
// so far, under the stall guard and the limit (guarded).
func (t *tierer) checkSums(ctx context.Context, root string, rels []string, bytes int64, progress func(int64)) ([]domain.TierSum, error) {
	hooksOf(ctx).setStep(domain.StepVerifying, bytes)
	mark := path.Join(root, verifyMark+strconv.FormatInt(verifySeq.Add(1), 10))
	measure := func(c context.Context) (int64, error) { return t.mover.SumsRead(c, mark) }
	return guarded(t, ctx, bytes, measure, progress, errCheckStalled, func(c context.Context) ([]domain.TierSum, error) {
		return t.mover.SumsWatched(c, root, rels, mark)
	})
}

// localCopy is a copy on this machine (bytes in all) under the stall guard and the limit (guarded).
func (t *tierer) localCopy(ctx context.Context, req domain.CopyRequest, bytes int64, progress func(int64)) ([]domain.TierSum, error) {
	return guarded(t, ctx, bytes, t.tmpBytes(req.DstRoot, req.Rels), progress, errCopyStalled, func(c context.Context) ([]domain.TierSum, error) {
		return t.mover.Copy(c, req)
	})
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

// retire moves units from the fast root to cold storage, never one that a job which has not
// ended needs or that a file was changed in lately, until the fast volume has want bytes free.
// The code is "" when it has; else it is the error code of the step or job that asked, with the
// detail (names, no paths). The move lock is taken for one unit at a time, so a stage waits for
// at most one unit's move.
func (t *tierer) retire(ctx context.Context, job *domain.Job, want int64, why string) (code, detail string) {
	defer t.clearStaging(ctx, job)
	return t.retireUnits(ctx, job, want, why, nil, false)
}

// retireLocked is retire with mu held for the whole retire (a stage making room). keep names
// units that must stay (the ones being staged).
func (t *tierer) retireLocked(ctx context.Context, job *domain.Job, want int64, why string, keep map[string]bool) (code, detail string) {
	return t.retireUnits(ctx, job, want, why, keep, true)
}

// pickUnit chooses the next unit to retire among cands (least recently used first): the least
// recently used one that alone closes gap, else the least recently used one. tried are left out.
func pickUnit(cands []domain.TierUnit, tried map[string]bool, gap int64) (domain.TierUnit, bool) {
	var first *domain.TierUnit
	for i := range cands {
		c := &cands[i]
		if tried[c.Rel] {
			continue
		}
		if c.Bytes >= gap {
			return *c, true
		}
		if first == nil {
			first = c
		}
	}
	if first == nil {
		return domain.TierUnit{}, false
	}
	return *first, true
}

// retirePins are the units a retire leaves alone: the ones jobs that have not ended need, keep,
// the ones a peer is copying and the ones disk.tiering.keep names.
func (t *tierer) retirePins(ctx context.Context, units []domain.TierUnit, keep map[string]bool) (map[string]bool, error) {
	pins, err := t.pinned(ctx, units)
	if err != nil {
		return nil, err
	}
	for u := range keep {
		pins[u] = true
	}
	for u := range t.heldFast(units) { // a peer is copying it
		pins[u] = true
	}
	held, _ := domain.TierNeeded(units, t.plan.Keep)
	for _, u := range held {
		pins[u.Rel] = true
	}
	return pins, nil
}

// phaseTimes keeps when each phase of a move began, for its log line.
type phaseTimes struct {
	now   func() time.Time
	order []string
	began map[string]time.Time
	ended time.Time
}

func (p *phaseTimes) mark(step string) {
	if _, ok := p.began[step]; !ok {
		p.order = append(p.order, step)
	}
	p.began[step] = p.now()
}

// attrs are the seconds of each phase, as log attributes.
func (p *phaseTimes) attrs() []any {
	end := p.now()
	var out []any
	for i, s := range p.order {
		to := end
		if i+1 < len(p.order) {
			to = p.began[p.order[i+1]]
		}
		out = append(out, s+"_seconds", to.Sub(p.began[s]).Seconds())
	}
	return out
}

// retireUnits is retire; with held, mu is held by the caller for the whole retire, else it is
// taken for each unit and given up between units so that a waiting stage runs.
func (t *tierer) retireUnits(ctx context.Context, job *domain.Job, want int64, why string, keep map[string]bool, held bool) (code, detail string) {
	p := t.plan
	locked := false
	lock := func() {
		if !held && !locked {
			t.mu.Lock()
			locked = true
		}
	}
	unlock := func() {
		if locked {
			t.mu.Unlock()
			locked = false
		}
	}
	defer unlock()
	lock()
	free, code, detail := t.free(ctx, p.FastVol)
	if code != "" || free >= want {
		return code, detail
	}
	// cold storage must be there (mounted, by the mount command if there is one) before
	// anything is moved to it, and nothing leaves the fast disk without it
	if code, detail := t.cold.Ready(ctx); code != "" {
		return code, detail
	}
	var moved, skipped []string
	tried := map[string]bool{}
	nPinned, recent := 0, 0
	for {
		if ctx.Err() != nil {
			return CodeDiskUnreadable, "stopped"
		}
		if t.recoverPending {
			t.recoverLocked(ctx)
		}
		// what moves next is decided again for each unit: while the lock was free another move
		// may have changed the disks, and the queue may have changed
		if free, code, detail = t.free(ctx, p.FastVol); code != "" || free >= want {
			return code, detail
		}
		fastFiles, err := t.mover.Files(ctx, p.Fast.Path)
		if err != nil {
			return CodeDiskUnreadable, "the models on the fast disk could not be listed: " + errText(err)
		}
		put, err := t.cold.forRetire(ctx)
		if err != nil {
			return CodeDiskUnreadable, "the models in cold storage could not be listed: " + errText(err)
		}
		fast := filesByRel(fastFiles)
		units := domain.TierUnits(fastFiles)
		pins, err := t.retirePins(ctx, units, keep)
		if err != nil {
			return CodeDiskUnreadable, "the queue could not be read: " + errText(err)
		}
		var cands []domain.TierUnit
		cands, recent = domain.TierCandidates(units, pins, t.usage(ctx, units), t.now(), p.Settle)
		nPinned = 0
		for _, u := range units {
			if pins[u.Rel] {
				nPinned++
			}
		}
		c, ok := pickUnit(cands, tried, want-free)
		if !ok {
			break
		}
		tried[c.Rel] = true
		t.log.Info("retiring a unit", "unit", c.Rel, "unit_bytes", c.Bytes, "free", free, "needed", want-free, "target", want)
		t.setStaging(ctx, job, "retiring "+c.Rel+" to "+t.coldWords(), c.Rel, c.Bytes)
		phases := &phaseTimes{now: t.now, began: map[string]time.Time{}}
		hooks := moveHooks{
			step: func(step string, total int64) {
				phases.mark(step)
				t.setStep(ctx, job, step, total)
			},
			enough: func(c context.Context) bool {
				f, code, _ := t.free(c, p.FastVol)
				return code == "" && f >= want
			},
		}
		mv, abort := t.retireOne(withHooks(ctx, hooks), c, fast, put, why, func(done int64) { t.progress(ctx, job, done) })
		t.record(ctx, job, mv)
		after, _, _ := t.free(ctx, p.FastVol)
		attrs := append([]any{"unit", c.Rel, "unit_bytes", c.Bytes, "free", after, "target", want, "skipped", mv.Skipped}, phases.attrs()...)
		t.log.Info("retire of a unit ended", attrs...)
		if abort != "" {
			return abort, mv.Skipped
		}
		if mv.Skipped != "" {
			skipped = append(skipped, c.Rel+" ("+mv.Skipped+")")
		} else {
			moved = append(moved, c.Rel)
		}
		// a stage that waits for the lock runs now, between two units
		unlock()
		lock()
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
// Skipped is set when the unit stayed where it was. The cold store first holds the unit,
// checked (put), and only then does the original go (takeOffFast). abort is set when the cold
// store cannot be used at all, which ends the retire.
func (t *tierer) retireOne(ctx context.Context, u domain.TierUnit, fast map[string]domain.TierFile, put coldPut, why string, progress func(int64)) (mv domain.ModelMove, abort string) {
	began := t.now()
	mv = domain.ModelMove{Unit: u.Rel, Direction: domain.MoveRetire, Bytes: u.Bytes, At: began.UTC(), Why: why}
	if t.plan.ColdPeer != nil {
		mv.Peer = t.plan.ColdPeer.Peer
	}
	copied, s, abort := put(ctx, u, fast, progress)
	if s != "" {
		mv.Skipped = s
		return mv, abort
	}
	// a job that needs the unit may have come while it was copied: it stays then (the copy in
	// cold storage does no harm). offMu keeps a stage from finding the unit on the fast disk
	// while it is being taken off.
	t.offMu.Lock()
	defer t.offMu.Unlock()
	if pins, err := t.pinned(ctx, []domain.TierUnit{u}); err != nil || pins[u.Rel] {
		mv.Skipped = "a job that has not ended needs it now, so it stays on the fast disk"
		return mv, ""
	}
	if s := t.takeOffFast(ctx, u); s != "" {
		mv.Skipped = s
		return mv, ""
	}
	mv.Seconds, mv.CopiedBytes = t.now().Sub(began).Seconds(), copied
	return mv, ""
}

// takeOffFast removes a unit that the cold store holds from the fast root, in two steps, so
// that a stop between them leaves it on both disks and never on neither: each file is renamed,
// then removed (start-up finishes a removal that did not). It says why when it could not.
func (t *tierer) takeOffFast(ctx context.Context, u domain.TierUnit) (skipped string) {
	p := t.plan
	var renamed []string
	for _, r := range u.Files {
		gone := path.Join(p.Fast.Path, r)
		if err := t.mover.Rename(ctx, gone, gone+domain.TierSuffixDel); err != nil {
			for _, x := range renamed {
				_ = t.mover.Rename(ctx, x+domain.TierSuffixDel, x)
			}
			return "it could not be taken off the fast disk: " + errText(err)
		}
		renamed = append(renamed, gone)
	}
	for _, r := range u.Files {
		if err := t.mover.Remove(ctx, p.Fast.Path, r+domain.TierSuffixDel); err != nil {
			return "it is in cold storage but could not be removed from the fast disk: " + errText(err)
		}
	}
	return ""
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
	// a job whose models are all on the fast disk does not wait for a move that runs
	t.offMu.Lock()
	onFast, err := t.fastUnits(ctx)
	var missing []string
	if err == nil {
		_, missing = domain.TierNeeded(onFast, needs)
	}
	t.offMu.Unlock()
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.clearStaging(ctx, job)
	p := t.plan
	if t.recoverPending {
		t.recoverLocked(ctx)
	}
	t.setStaging(ctx, job, "checking the models", "", 0)
	onFast, err = t.fastUnits(ctx)
	if err != nil {
		return err
	}
	have, missing := domain.TierNeeded(onFast, needs)
	if len(missing) == 0 {
		return nil
	}
	hooks := moveHooks{step: func(step string, total int64) { t.setStep(ctx, job, step, total) }}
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
		// a source may hold only part of a model folder (a loose file retired beside a variant
		// that stayed): its units are those the fast root would make
		onSrc = domain.TierRegroup(onSrc, domain.TierDeep(onFast))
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
			r, err := t.stageOne(withHooks(ctx, hooks), o.src, o.unit, func(done int64) { t.progress(ctx, job, done) })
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
		if from != "" && (from != t.cold.Name() || t.plan.ColdPeer != nil) { // cold storage here goes unnamed
			why += " (from " + from + ")"
		}
		mv := domain.ModelMove{Unit: u.Rel, Direction: domain.MoveStage, Bytes: u.Bytes, At: began.UTC(), Seconds: t.now().Sub(began).Seconds(), Why: why}
		if reason != "" {
			mv.Skipped = reason
			t.record(ctx, job, mv)
			return &tierFailure{domain.CodeTierFailed, u.Rel + ": " + reason}
		}
		copied := u.Bytes // a stage copies every file of the unit
		mv.CopiedBytes = &copied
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
	hooksOf(ctx).setStep(domain.StepCopying, u.Bytes)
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
	return t.place(ctx, p.Fast.Path, u.Files, want, progress)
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
	t.recoverLocked(ctx)
}

// recoverLocked is recover with mu held. With cold storage on a peer that did not answer, a
// removal that was begun is left alone and tried again before the next move (recoverPending).
func (t *tierer) recoverLocked(ctx context.Context) {
	t.recoverPending = false
	p := t.plan
	fast, err := t.mover.Files(ctx, p.Fast.Path)
	if err != nil {
		t.log.Warn("tiering recovery: the fast disk could not be listed", "error", errText(err))
		return
	}
	// cold storage is only looked at: recovery never runs the mount command
	cold, coldOK := t.cold.peek(ctx)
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
	root := p.Fast.Path
	for _, f := range domain.TierLeftovers(fast) {
		unit, kind, _ := domain.TierLeftover(f.Rel)
		switch {
		case kind == domain.TierSuffixTmp:
			t.log.Warn("tiering recovery: removing an unfinished copy", "entry", f.Rel, "root", root)
			drop(root, f.Rel)
		case coldOK && coldBy[unit].Rel != "":
			t.log.Warn("tiering recovery: finishing a removal; cold storage has the file", "file", unit)
			drop(root, f.Rel)
		case coldOK && fastBy[unit].Rel == "":
			t.log.Warn("tiering recovery: putting back a file whose removal was begun but is not in cold storage", "file", unit)
			if err := t.mover.Rename(ctx, path.Join(root, f.Rel), path.Join(root, unit)); err != nil {
				t.log.Warn("tiering recovery: could not put it back", "file", unit, "error", errText(err))
			}
		default:
			t.log.Warn("tiering recovery: left alone, the cold side is not known or both sides have the file", "entry", f.Rel)
			if !coldOK && t.plan.ColdPeer != nil {
				t.recoverPending = true
			}
		}
	}
	if coldOK {
		t.cold.dropLeftovers(ctx, cold)
	}
}
