package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The background lane runs jobs with "lane": "background" beside the main job. Such a job
// never touches the model server: it neither stops, starts, restarts nor checks it, and it
// never takes the server or the restore lock. Its steps run as the main lane's do (guards,
// progress, spans, pause, cancel); only the install and the restore are left out. Up to
// limits.background_slots of them run at once, in the order of the queue.

// laneSig is what a step run needs from the lane it runs in: its cancel and pause signals,
// and where its state is shown. The main lane and each background job have their own.
type laneSig struct {
	cancel     <-chan string
	pause      <-chan struct{}
	setCurrent func(job, state, step string)
	setGuard   func(mem, floor float64)
	setPausing func(what string, since *time.Time, limit int)
}

// mainSig is the main lane's signals: the runner's own channels and status.
func (r *Runner) mainSig() laneSig {
	return laneSig{cancel: r.cancelCh, pause: r.pauseCh, setCurrent: r.setCurrent, setGuard: r.setGuard, setPausing: r.setPausingSince}
}

// pauseKey is the setting that holds the pause asked for a job. The main lane runs one job,
// so it has one; each background job has its own.
func pauseKey(job *domain.Job) string {
	if job.Spec.LaneName() != domain.LaneMain {
		return keyJobPause + ".bg." + job.ID
	}
	return keyJobPause
}

// backgroundLane holds the jobs of a lane beside the main one that work now: the background
// lane, or the build lane (see build.go), which works the same way with its own slots, its
// admission by memory claim and its own run of a job.
type backgroundLane struct {
	lane    string
	mu      sync.Mutex
	runs    map[string]*bgRun
	wake    chan struct{}
	wg      sync.WaitGroup
	changes *Changes
}

// bgRun is a background job that works now: what it shows and how it is signalled.
type bgRun struct {
	slot  int // the ledger's slot (1 to limits.background_slots)
	claim int // a build's memory claim in GiB (0 in the background lane)
	// pool is the cloud pool a build runs in ("" for a local job). A cloud job claims no
	// local memory and holds no build slot: its slots are the pool's (cloudSlotBase on).
	pool  string
	id    string
	owner string
	state string
	step  string
	since time.Time
	// stepSince: when the current step began (set when the step's name changes).
	stepSince time.Time
	pausing   string
	cancel    chan string
	pause     chan struct{}
}

func newBackgroundLane(lane string) *backgroundLane {
	return &backgroundLane{lane: lane, runs: map[string]*bgRun{}, wake: make(chan struct{}, 1), changes: newChanges()}
}

// wakeLoop tells the lane's loop that a slot may be free or a job has arrived.
func (b *backgroundLane) wakeLoop() {
	if b == nil {
		return
	}
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// cloudSlotBase numbers the slots of cloud jobs apart from the lane's own slots.
const cloudSlotBase = 1000

func (b *backgroundLane) add(job *domain.Job, pool string) *bgRun {
	b.mu.Lock()
	defer b.mu.Unlock()
	used := map[int]bool{}
	for _, r := range b.runs {
		used[r.slot] = true
	}
	slot := 1
	if pool != "" {
		slot = cloudSlotBase
	}
	for used[slot] {
		slot++
	}
	claim := 0
	if job.Spec.Build != nil && pool == "" {
		claim = job.Spec.Build.MemoryGiB
	}
	run := &bgRun{slot: slot, claim: claim, pool: pool, id: job.ID, owner: job.Owner, state: domain.JobInstalling.String(), since: time.Now().UTC(),
		cancel: make(chan string, 1), pause: make(chan struct{}, 1)}
	b.runs[job.ID] = run
	b.changes.bump()
	return run
}

func (b *backgroundLane) remove(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.runs, id)
	b.changes.bump()
}

// slotOf is the slot of a running background job, 0 when it holds none.
func (b *backgroundLane) slotOf(id string) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if run, ok := b.runs[id]; ok {
		return run.slot
	}
	return 0
}

// freeSlots lists the slots from 1 to n that no job holds.
func (b *backgroundLane) freeSlots(n int) []int {
	b.mu.Lock()
	defer b.mu.Unlock()
	used := map[int]bool{}
	for _, r := range b.runs {
		used[r.slot] = true
	}
	var out []int
	for s := 1; s <= n; s++ {
		if !used[s] {
			out = append(out, s)
		}
	}
	return out
}

func (b *backgroundLane) has(id string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.runs[id]
	return ok
}

func (b *backgroundLane) count() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, run := range b.runs {
		if run.pool == "" {
			n++ // cloud jobs hold no slot of the lane
		}
	}
	return n
}

// cloudCount is how many jobs of the cloud pool run in the lane.
func (b *backgroundLane) cloudCount(pool string) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, run := range b.runs {
		if run.pool == pool {
			n++
		}
	}
	return n
}

// cancel passes a cancel to a running background job; false when the job does not run here.
func (b *backgroundLane) cancel(id string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	run, ok := b.runs[id]
	b.mu.Unlock()
	if ok {
		select {
		case run.cancel <- id:
		default: // the persisted flag is read before each step
		}
	}
	return ok
}

func (b *backgroundLane) pauseWake(id string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	run, ok := b.runs[id]
	b.mu.Unlock()
	if ok {
		select {
		case run.pause <- struct{}{}:
		default: // the stored request is read at every guard poll
		}
	}
}

// update changes a running job's shown state under the lane's lock.
func (b *backgroundLane) update(run *bgRun, change func()) {
	b.mu.Lock()
	change()
	b.mu.Unlock()
	b.changes.bump()
}

// sig is the step signals of one background job.
func (b *backgroundLane) sig(run *bgRun) laneSig {
	return laneSig{
		cancel: run.cancel, pause: run.pause,
		setCurrent: func(_, state, step string) {
			b.update(run, func() {
				if step != run.step {
					run.stepSince = time.Now().UTC()
				}
				run.state, run.step = state, step
			})
		},
		setGuard: func(float64, float64) {}, // the guard reading shown is the main lane's
		setPausing: func(what string, _ *time.Time, _ int) {
			b.update(run, func() { run.pausing = what })
		},
	}
}

// snapshot lists the background jobs that work now, oldest first.
func (b *backgroundLane) snapshot() []domain.BackgroundRun {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.runs) == 0 {
		return nil
	}
	out := make([]domain.BackgroundRun, 0, len(b.runs))
	for _, run := range b.runs {
		since := run.since
		br := domain.BackgroundRun{ID: run.id, Owner: run.owner, State: run.state, Step: run.step, Since: &since, Pausing: run.pausing}
		if !run.stepSince.IsZero() && run.step != "" {
			ss := run.stepSince
			br.StepSince = &ss
		}
		out = append(out, br)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Since.Equal(*out[j].Since) {
			return out[i].Since.Before(*out[j].Since)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// wait returns once every background job has ended.
func (b *backgroundLane) wait() {
	if b != nil {
		b.wg.Wait()
	}
}

// bgSlots is how many background jobs may run at once (limits.background_slots).
func (r *Runner) bgSlots() int {
	if n := r.policy().BackgroundSlots; n > 0 {
		return n
	}
	return 1
}

// slotsOf is how many jobs of a lane beside the main one may run at once.
func (r *Runner) slotsOf(b *backgroundLane) int {
	if b.lane == domain.LaneBuild {
		return r.buildSlots()
	}
	return r.bgSlots()
}

// bgLoop starts a lane's jobs as slots free up and the queue has work, until ctx ends.
func (r *Runner) bgLoop(ctx, work context.Context, b *backgroundLane) {
	idle := r.cfg.IdlePoll
	if idle <= 0 {
		idle = 5 * time.Second
	}
	for ctx.Err() == nil {
		r.bgStart(ctx, work, b)
		t := time.NewTimer(idle)
		select {
		case <-b.wake:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
}

// bgHeld reports whether the queue is paused, and whether it is halted in a way that holds
// the lanes beside the main one: a halt that concerns only the main lane (the baseline's
// restore or check, an engine that did not come up) leaves them running.
func (r *Runner) bgHeld(work context.Context) (paused, halted bool) {
	_, paused, _ = r.store.GetSetting(work, keyPaused)
	code, isHalted, _ := r.store.GetSetting(work, keyHalted)
	return paused, isHalted && domain.HaltHoldsAllLanes(code)
}

// bgStart does what the background lane has to do now. Jobs an earlier daemon left running
// are taken over, or recovered, as the main lane does it. While the queue is paused or
// halted for the whole machine nothing new starts; otherwise paused jobs asked to go on run again, and pending
// jobs start while slots are free.
func (r *Runner) bgStart(ctx, work context.Context, b *backgroundLane) {
	if b.lane == domain.LaneBuild && r.now().Sub(r.swept) >= 10*time.Minute {
		r.swept = r.now()
		r.sweepArtifacts(work) // the artifacts' retention, every ten minutes and after each build
	}
	// This lane runs while a job works in the main lane, so it also sees to the
	// reservation's deadline.
	rv, err := r.resv.current(work)
	if err != nil {
		r.log.Error("reservation", "error", errText(err))
		return
	}
	paused, halted := r.bgHeld(work)
	stopped := paused || halted
	for _, slot := range b.freeSlots(r.slotsOf(b)) {
		r.ledIdleSlot(b.lane, slot, paused, halted, rv, false)
	}
	r.bgUnfinished(ctx, work, b, stopped)
	if b.lane == domain.LaneBuild && r.policy().Cluster != nil {
		r.resumePreempted(work) // the builds a cluster job's hold paused go on once it is over
	}
	if stopped {
		r.log.Debug("lane held; no job starts in it", "lane", b.lane, "paused", paused, "halted", halted)
		return
	}
	r.bgPaused(ctx, work, b, rv)
	r.bgPending(ctx, work, b, rv)
}

// bgUnfinished takes over or recovers the background jobs an earlier daemon left active.
func (r *Runner) bgUnfinished(ctx, work context.Context, b *backgroundLane, stopped bool) {
	active, _, err := r.store.ListJobs(work, domain.JobFilter{
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting}, Lane: b.lane, Limit: 50})
	if err != nil {
		r.log.Error("list background jobs", "error", errText(err))
		return
	}
	for _, job := range active {
		if b.has(job.ID) || (r.cloudPoolOf(job) == "" && b.count() >= r.slotsOf(b)) {
			continue
		}
		if att := r.bgAttach(work, job); att != nil {
			r.bgSpawn(ctx, work, b, job, att, bgTakeOver)
			continue
		}
		if stopped {
			continue
		}
		final, code, err := r.bgRecover(work, job)
		if err != nil {
			r.log.Error("recover background job", "job", job.ID, "error", errText(err))
			continue
		}
		if final >= 0 {
			r.log.Info("background job finished on recovery", "job", job.ID, "state", final.String(), "error", code)
			if err := r.finish(work, job, final, code, false); err != nil {
				r.log.Error("finish background job", "job", job.ID, "error", errText(err))
			}
			if pool := r.cloudPoolOf(job); pool != "" && final != domain.JobDone {
				// Its task must not run on, but ending it waits on the provider (up to
				// cloudEndTimeout): that runs beside the lane, which goes on recovering. It
				// outlives a stop (work, not ctx): the job is already final, so nothing would
				// retry it; the lane's wait covers it.
				runtime := string(rootdomain.CloudRuntimeKind(pool))
				b.wg.Add(1)
				go func(job *domain.Job) {
					defer b.wg.Done()
					r.cloudEnd(work, runtime, job)
					r.dropCheckout(work, runtime, job)
				}(job)
			}
			continue
		}
		r.bgSpawn(ctx, work, b, job, nil, bgRecovered)
	}
}

// bgAttach takes over a step of a background job that an earlier daemon left running, or
// that ended while no daemon watched. Nil when there is none to take over.
func (r *Runner) bgAttach(work context.Context, job *domain.Job) *attachment {
	if job.Run.Final != "" {
		return nil
	}
	for i := range job.Run.Steps {
		rec := &job.Run.Steps[i]
		if rec.Outcome != domain.OutcomeRunning || rec.StatusFile == "" {
			continue
		}
		proc, state := r.steps.Attach(work, domain.StepHandle{Unit: attachUnit(rec.Unit), PID: rec.PID, Status: rec.StatusFile})
		switch state {
		case domain.StepRunning:
			r.log.Info("a running background step was found; taking it over", "job", job.ID, "step", rec.Name, "pid", rec.PID)
		case domain.StepFinished:
			r.log.Info("a background step ended while no daemon watched; reading its result", "job", job.ID, "step", rec.Name)
		default:
			if state == domain.StepUnconfirmed {
				// started again under the same unit, which adopts the task if there is one
				r.log.Info("a cloud step was about to start; its task is looked for and started if there is none", "job", job.ID, "step", rec.Name)
				return nil
			}
			if domain.IsCloudStepUnit(rec.Unit) {
				// never submitted again from a takeover: the step ends as lost
				r.log.Warn("a cloud step cannot be taken over", "job", job.ID, "step", rec.Name)
				return &attachment{job: job.ID, step: i, proc: lostCloudStep(rec), finished: true}
			}
			r.log.Info("a background step is gone without a result; it will be run again", "job", job.ID, "step", rec.Name)
			return nil
		}
		return &attachment{job: job.ID, step: i, proc: proc, finished: state == domain.StepFinished}
	}
	return nil
}

// bgRecover works out how an unfinished background job goes on, as recover does for the main
// lane: a step that was running is run again (a resume is counted) when its tool can resume.
// It returns the end state when the job cannot go on (final < 0 otherwise). Nothing is
// restored: a background job holds no server.
func (r *Runner) bgRecover(work context.Context, job *domain.Job) (domain.JobState, string, error) {
	cur, killed := -1, false
	for i := range job.Run.Steps {
		rec := &job.Run.Steps[i]
		if rec.PID != 0 && rec.Out != "" {
			if r.steps.KillOrphan(work, rec.PID, rec.Out) {
				killed = true
				r.log.Info("killed a left-over background step process", "job", job.ID, "pid", rec.PID)
			}
			rec.PID = 0
		}
		r.removeStepContainer(work, job, rec)
		if cur < 0 && !rec.Final() {
			cur = i
		}
	}
	isReentrant := cur >= 0 && cur < len(job.Spec.Steps) && r.policy().Tools[job.Spec.Steps[cur].Tool].Reentrant
	final, code := domain.JobState(-1), ""
	switch {
	case job.Run.Final != "":
		final, _ = domain.ParseJobState(job.Run.Final)
		code = job.Error
	case job.CancelRequested:
		final, code = domain.JobCancelled, domain.CodeCancelled
	case r.rebooted && !isReentrant:
		final, code = domain.JobFailed, domain.CodeInterruptedByReboot
	case cur < 0 && len(job.Run.Steps) > 0:
		// every step finished: the end state is decided without running anything
	case job.Run.Resumes >= r.cfg.MaxResumes && !isReentrant:
		final, code = domain.JobFailed, domain.CodeTooManyResumes
	case cur >= 0 && (job.Run.Steps[cur].Outcome == domain.OutcomeRunning || job.Run.Steps[cur].Outcome == domain.OutcomeInterrupted) &&
		!r.policy().Tools[job.Spec.Steps[cur].Tool].Resumable && !isReentrant && !job.Spec.IsBuild(): // a build's step is run again
		final, code = domain.JobFailed, domain.CodeNotResumable
	}
	r.recoverExecution(work, job, cur, killed, final < 0)
	if final >= 0 {
		return final, code, nil
	}
	job.Run.Resumes++
	if err := r.store.UpdateJob(work, job); err != nil {
		return -1, "", err
	}
	if job.State != domain.JobInstalling {
		if err := r.fsm.fire(work, job.ID, domain.TriggerResume); err != nil {
			return domain.JobFailed, domain.CodeNotResumable, nil
		}
	}
	return -1, "", nil
}

// bgPaused finishes the paused background jobs cancelled meanwhile, and starts again those
// asked to resume while slots are free.
func (r *Runner) bgPaused(ctx, work context.Context, b *backgroundLane, rv *domain.Reservation) {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: b.lane, Limit: 50})
	if err != nil {
		r.log.Error("list paused background jobs", "error", errText(err))
		return
	}
	for _, job := range jobs {
		if b.has(job.ID) {
			continue
		}
		if job.CancelRequested {
			for i := range job.Run.Steps {
				switch rec := &job.Run.Steps[i]; {
				case rec.Parked():
					rec.Outcome = domain.OutcomeCancelled
				case !rec.Final():
					rec.Outcome = domain.OutcomeSkipped
				}
			}
			_ = r.store.DeleteSetting(work, keyJobResume+job.ID)
			r.log.Info("paused background job cancelled", "job", job.ID)
			if err := r.finish(work, job, domain.JobCancelled, domain.CodeCancelled, false); err != nil {
				r.log.Error("finish background job", "job", job.ID, "error", errText(err))
			}
			continue
		}
		if _, want, _ := r.store.GetSetting(work, keyJobResume+job.ID); !want || b.count() >= r.slotsOf(b) || (rv != nil && rv.HoldBackground && rv.Owner != job.Owner) {
			continue
		}
		if err := r.bgUnpause(work, job); err != nil {
			r.log.Error("resume background job", "job", job.ID, "error", errText(err))
			continue
		}
		if !r.admits(work, b, job) {
			continue
		}
		r.bgSpawn(ctx, work, b, job, nil, bgResumed)
	}
}

// bgUnpause takes a paused background job back: its stopped step runs again.
func (r *Runner) bgUnpause(work context.Context, job *domain.Job) error {
	for i := range job.Run.Steps {
		if rec := &job.Run.Steps[i]; rec.Parked() {
			rec.Resumes++
			rec.FinishedAt = nil
		}
	}
	job.Run.Pause = nil
	job.Run.ErrorDetail = ""
	job.Run.WaitingFor, job.Run.WaitingSince = "", nil
	domain.SyncWaiting(job)
	if err := r.store.UpdateJob(work, job); err != nil {
		return err
	}
	if err := r.fsm.fire(work, job.ID, domain.TriggerUnpause); err != nil {
		return err
	}
	_ = r.store.DeleteSetting(work, keyJobResume+job.ID)
	return nil
}

// bgPending starts pending background jobs while slots are free. A job is moved to its
// installing state before it is handed to its goroutine, so it is not picked twice.
//
// Cloud jobs form a lane of their own (design 7.7): local jobs and cloud jobs are taken
// from the same queue in its order, but each class is admitted on its own, so a cloud job
// waiting for its pool never holds up a local build, and a local build waiting for memory
// never holds up a cloud job.
func (r *Runner) bgPending(ctx, work context.Context, b *backgroundLane, rv *domain.Reservation) {
	r.bgPendingLocal(ctx, work, b, rv)
	r.bgPendingCloud(ctx, work, b, rv)
}

// bgPendingLocal starts the lane's local (not cloud) pending jobs in queue order; the
// first that may not start waits, and the local jobs behind it with it.
func (r *Runner) bgPendingLocal(ctx, work context.Context, b *backgroundLane, rv *domain.Reservation) {
	for ctx.Err() == nil {
		job, err := r.nextAllowed(work, b.lane, "", rv)
		if err == nil && r.cloudPoolOf(job) != "" {
			job, err = r.nextOfClass(work, b.lane, rv, false)
		}
		if errors.Is(err, domain.ErrNotFound) {
			return
		}
		if err != nil {
			r.log.Error("next background job", "error", errText(err))
			return
		}
		if n := b.count(); n >= r.slotsOf(b) {
			r.log.Debug("job waits for a free slot", "lane", b.lane, "job", job.ID, "running", n, "slots", r.slotsOf(b))
			return
		}
		if !r.admits(work, b, job) {
			return // it waits (for memory, or for a quiet job), and the local jobs behind it with it
		}
		if err := r.fsm.fire(work, job.ID, domain.TriggerStart); err != nil {
			return // cancelled between the query and the start
		}
		r.bgSpawn(ctx, work, b, job, nil, bgNew)
	}
}

// bgPendingCloud starts the lane's pending cloud jobs in queue order, each in its pool's
// slots: no local memory claim, no build slot and no local holds. A job whose pool is full
// or not brokered here waits with a visible reason; jobs of other pools go past it.
func (r *Runner) bgPendingCloud(ctx, work context.Context, b *backgroundLane, rv *domain.Reservation) {
	jobs, err := r.store.PendingInOrder(work, b.lane, "")
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			r.log.Error("next cloud job", "error", errText(err))
		}
		return
	}
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		pool := r.cloudPoolOf(job)
		if pool == "" || !r.classAllowed(work, b.lane, rv, job) || !r.cloudAdmits(b, job, pool) {
			continue
		}
		if err := r.fsm.fire(work, job.ID, domain.TriggerStart); err != nil {
			continue // cancelled between the query and the start
		}
		r.bgSpawn(ctx, work, b, job, nil, bgNew)
	}
}

// classAllowed says whether a reservation and the start blocks let a pending job of a lane
// beside the main one start (what nextStartable checks).
func (r *Runner) classAllowed(ctx context.Context, lane string, rv *domain.Reservation, j *domain.Job) bool {
	if rv != nil && j.Owner != rv.Owner && (lane == domain.LaneMain || rv.HoldBackground) {
		return false
	}
	return !r.startBlocked(ctx, j)
}

// nextOfClass is the first pending job of a lane, in queue order, that is a cloud job
// (cloud) or a local one (!cloud) and may start.
func (r *Runner) nextOfClass(ctx context.Context, lane string, rv *domain.Reservation, cloud bool) (*domain.Job, error) {
	jobs, err := r.store.PendingInOrder(ctx, lane, "")
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if (r.cloudPoolOf(j) != "") == cloud && r.classAllowed(ctx, lane, rv, j) {
			return j, nil
		}
	}
	return nil, fmt.Errorf("next pending job: %w", domain.ErrNotFound)
}

// bgMode says how a background job's goroutine begins.
type bgMode int

const (
	bgNew       bgMode = iota // a pending job, just started
	bgResumed                 // a paused job asked to go on
	bgRecovered               // a job an earlier daemon left unfinished, run again
	bgTakeOver                // a step an earlier daemon left running, taken over
)

// bgSpawn runs a job of a lane beside the main one in a goroutine of its own, registered in
// the lane.
func (r *Runner) bgSpawn(ctx, work context.Context, b *backgroundLane, job *domain.Job, att *attachment, mode bgMode) {
	run := b.add(job, r.cloudPoolOf(job))
	if r.hw != nil && run.claim > 0 {
		// admitted builds reserved their claim already; a resumed or recovered one holds it
		// from now on as well (it runs whatever the ledger says)
		c, _ := r.hw.Claim(rootdomain.HardwareClaimJobPrefix + job.ID) // keeps its devices and machine hold
		c.Owner, c.MemoryBytes = rootdomain.HardwareClaimJobPrefix+job.ID, int64(float64(run.claim)*bytesPerGiB)
		r.hw.Record(c)
	}
	b.wg.Add(1)
	slot := run.slot
	go func() {
		defer func() {
			b.remove(job.ID)
			if r.hw != nil {
				r.hw.Release(rootdomain.HardwareClaimJobPrefix + job.ID) // its memory is free in the node's ledger
			}
			if ctx.Err() == nil { // a stop leaves the slot as it is: the ledger's stop records it
				paused, halted := r.bgHeld(work)
				rv, _ := r.resv.current(work)
				r.ledIdleSlot(b.lane, slot, paused, halted, rv, true)
			}
			b.wakeLoop()
			r.wake() // a build may wait for this job (a quiet one), a main job for this build
			b.wg.Done()
		}()
		var err error
		if b.lane == domain.LaneBuild {
			err = r.runBuild(ctx, work, b, job, run, att, mode)
		} else {
			err = r.runBackground(ctx, work, b, job, run, att, mode)
		}
		r.execs.settle(job)
		if err != nil {
			r.log.Error("job stopped", "lane", b.lane, "job", job.ID, "error", errText(err))
		}
	}()
}

// runBackground takes one background job from its start to its end state. It is runJob
// without the install and the restore.
func (r *Runner) runBackground(ctx, work context.Context, b *backgroundLane, job *domain.Job, run *bgRun, att *attachment, mode bgMode) error {
	sig := b.sig(run)
	if mode == bgNew {
		now := r.now().UTC()
		job.StartedAt, job.Error, job.FinishedAt = &now, "", nil
		job.Run = domain.RunRecord{Results: r.jobDir(job.ID)}
		for i, s := range job.Spec.Steps {
			job.Run.Steps = append(job.Run.Steps, domain.StepResult{Name: domain.StepName(i, s), Tool: s.Tool})
		}
		if err := r.store.UpdateJob(work, job); err != nil {
			return err
		}
	}
	sig.setCurrent(job.ID, domain.JobRunning.String(), "")
	if att == nil {
		if err := r.fsm.fire(work, job.ID, domain.TriggerInstalled); err != nil {
			return err
		}
		body := map[string]any{"job": job.ID, "owner": job.Owner, "priority": job.Priority, "steps": len(job.Spec.Steps),
			"lane": b.lane, "resumed": mode != bgNew}
		title := "job started "
		if mode == bgResumed {
			title = "job resumed "
		}
		r.notify(work, job.Spec.Notify.Topic, title+job.ID, body, 3)
	}
	r.log.Info("background job running", "job", job.ID, "owner", job.Owner, "mode", mode)
	if att != nil {
		r.ledJob(job, domain.UsageStep, att.step)
		r.execs.reattach(job, r.admitted(job), att.step, !att.finished, exitedAt(att.proc))
		if run.pool == "" {
			r.led.TakenOver(work, r.led.slotLaneOf(b.lane, run.slot), job.ID, !att.finished)
		}
	} else {
		r.ledJob(job, domain.UsageSetup, -1)
		r.execs.begin(job, r.admitted(job))
		r.execs.enter(job, domain.PhaseSetup, -1)
	}

	todo := false
	for _, rec := range job.Run.Steps {
		todo = todo || !rec.Final()
	}
	stopped := ""
	var waits *jobWaits
	if todo && att == nil {
		if waits = r.newJobWaits(ctx, work, job, "start"); waits != nil {
			waits.begin()
		}
	}
	defer waits.abort()
	for i := range job.Run.Steps {
		rec := &job.Run.Steps[i]
		if rec.Final() {
			continue
		}
		if stopped != "" {
			rec.Outcome = domain.OutcomeSkipped
			continue
		}
		var taken domain.StepProcess
		if att != nil && att.step == i {
			taken = att.proc
		}
		if taken == nil {
			verdict, name := waits.need(work, i)
			if verdict != waitGo {
				rec.Outcome = domain.OutcomeSkipped
				switch verdict {
				case waitTimedOut:
					stopped = domain.CodeResourceUnavailable
					continue
				case waitCancelled:
					stopped = domain.OutcomeCancelled
					continue
				case waitPaused:
					waits.abort()
					rec.Outcome = ""
					return r.parkForWait(work, job, name)
				default:
					rec.Outcome = ""
					_ = r.store.UpdateJob(work, job)
					return nil
				}
			}
		}
		clock := newJobClock(job, r.now())
		outcome := r.runStep(ctx, work, job, i, clock, taken, sig)
		job.Run.RanSeconds += r.now().Sub(clock.began).Seconds()
		_ = r.store.UpdateJob(work, job)
		switch outcome {
		case outcomeLeft, domain.OutcomeInterrupted:
			return nil // the step runs on, or stays running: the next start picks the job up
		case domain.OutcomePaused:
			return r.pauseJob(work, job, i)
		case domain.OutcomeYielded:
			return r.yieldJob(work, job, i)
		case domain.OutcomeGuard, domain.OutcomeGuardRead, domain.OutcomeTimeout, domain.OutcomeStalled, domain.OutcomeCancelled:
			stopped = outcome
		}
		if rec.Error == domain.CodeYieldLimit {
			stopped = domain.CodeYieldLimit
		}
		if rec.Error == domain.CodeDiskLow || rec.Error == CodeDiskUnreadable || rec.Error == domain.CodeDiskUnavailable {
			stopped = rec.Error
		}
		if req := r.pauseRequest(work, job); req != nil && stopped == "" {
			next := -1
			for k := i + 1; k < len(job.Run.Steps); k++ {
				if !job.Run.Steps[k].Final() {
					next = k
					break
				}
			}
			if next >= 0 {
				return r.pauseJob(work, job, -1)
			}
			_ = r.store.DeleteSetting(work, pauseKey(job))
		}
	}
	if todo {
		if err := r.fsm.fire(work, job.ID, domain.TriggerCollect); err != nil {
			return err
		}
		sig.setCurrent(job.ID, domain.JobCollecting.String(), "")
		r.ledJob(job, domain.UsageCollect, -1)
		r.execs.enter(job, domain.PhaseCollect, -1)
	}
	allOK := true
	for _, rec := range job.Run.Steps {
		allOK = allOK && rec.Outcome == domain.OutcomeOK
	}
	final, code := domain.JobDone, ""
	switch {
	case stopped == domain.OutcomeCancelled:
		final, code = domain.JobCancelled, domain.CodeCancelled
	case stopped != "":
		final, code = domain.JobFailed, stopped
	case !allOK:
		final, code = domain.JobFailed, domain.CodeStepFailed
	}
	return r.finish(work, job, final, code, false)
}

// laneBody adds the lane to the body of a notification about a background job; the main
// lane's bodies are left as they were.
func laneBody(body map[string]any, job *domain.Job) map[string]any {
	if lane := job.Spec.LaneName(); lane != domain.LaneMain {
		body["lane"] = lane
	}
	return body
}

// sideLane is the lane beside the main one that a job belongs to, nil for a main job (and
// for a build job on a daemon without builds).
func (r *Runner) sideLane(job *domain.Job) *backgroundLane {
	switch job.Spec.LaneName() {
	case domain.LaneBackground:
		return r.bg
	case domain.LaneBuild:
		return r.bl
	}
	return nil
}

// pauseWakeJob wakes the lane of a job that was asked to pause.
func (r *Runner) pauseWakeJob(job *domain.Job) {
	if b := r.sideLane(job); b != nil {
		b.pauseWake(job.ID)
		return
	}
	r.pauseWake()
}

// holdsJob reports whether a job's step runs now, in any lane.
func (r *Runner) holdsJob(id string) bool {
	if r.bg.has(id) || r.bl.has(id) {
		return true
	}
	return r.snapshot().CurrentJob == id
}

// lostStep is a finished cloud step that no runner here can take over.
type lostStep struct {
	h    domain.StepHandle
	done chan struct{}
}

func lostCloudStep(rec *domain.StepResult) domain.StepProcess {
	p := &lostStep{h: domain.StepHandle{Unit: rec.Unit, Status: rec.StatusFile}, done: make(chan struct{})}
	close(p.done)
	return p
}

func (p *lostStep) PID() int                  { return 0 }
func (p *lostStep) Handle() domain.StepHandle { return p.h }
func (p *lostStep) Done() <-chan struct{}     { return p.done }
func (p *lostStep) ExitCode() int             { return 1 }
func (p *lostStep) Stop(context.Context)      {}
func (p *lostStep) Reason() string            { return domain.CodeCloudLost }
