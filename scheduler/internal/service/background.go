package service

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"nexus/internal/domain"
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
	if job.Spec.LaneName() == domain.LaneBackground {
		return keyJobPause + ".bg." + job.ID
	}
	return keyJobPause
}

// backgroundLane holds the background jobs that work now.
type backgroundLane struct {
	mu      sync.Mutex
	runs    map[string]*bgRun
	wake    chan struct{}
	wg      sync.WaitGroup
	changes *Changes
}

// bgRun is a background job that works now: what it shows and how it is signalled.
type bgRun struct {
	slot  int // the ledger's slot (1 to limits.background_slots)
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

func newBackgroundLane() *backgroundLane {
	return &backgroundLane{runs: map[string]*bgRun{}, wake: make(chan struct{}, 1), changes: newChanges()}
}

// wakeLoop tells the lane's loop that a slot may be free or a job has arrived.
func (b *backgroundLane) wakeLoop() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *backgroundLane) add(job *domain.Job) *bgRun {
	b.mu.Lock()
	defer b.mu.Unlock()
	used := map[int]bool{}
	for _, r := range b.runs {
		used[r.slot] = true
	}
	slot := 1
	for used[slot] {
		slot++
	}
	run := &bgRun{slot: slot, id: job.ID, owner: job.Owner, state: domain.JobInstalling.String(), since: time.Now().UTC(),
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
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.runs[id]
	return ok
}

func (b *backgroundLane) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.runs)
}

// cancel passes a cancel to a running background job; false when the job does not run here.
func (b *backgroundLane) cancel(id string) bool {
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
func (b *backgroundLane) wait() { b.wg.Wait() }

// bgSlots is how many background jobs may run at once (limits.background_slots).
func (r *Runner) bgSlots() int {
	if n := r.cfg.Policy.BackgroundSlots; n > 0 {
		return n
	}
	return 1
}

// bgLoop starts background jobs as slots free up and the queue has work, until ctx ends.
func (r *Runner) bgLoop(ctx, work context.Context) {
	idle := r.cfg.IdlePoll
	if idle <= 0 {
		idle = 5 * time.Second
	}
	for ctx.Err() == nil {
		r.bgStart(ctx, work)
		t := time.NewTimer(idle)
		select {
		case <-r.bg.wake:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
}

// bgStart does what the background lane has to do now. Jobs an earlier daemon left running
// are taken over, or recovered, as the main lane does it. While the queue is paused or
// halted nothing new starts; otherwise paused jobs asked to go on run again, and pending
// jobs start while slots are free.
func (r *Runner) bgStart(ctx, work context.Context) {
	// This lane runs while a job works in the main lane, so it also sees to the
	// reservation's deadline.
	rv, err := r.resv.current(work)
	if err != nil {
		r.log.Error("reservation", "error", errText(err))
		return
	}
	_, paused, _ := r.store.GetSetting(work, keyPaused)
	_, halted, _ := r.store.GetSetting(work, keyHalted)
	stopped := paused || halted
	for _, slot := range r.bg.freeSlots(r.bgSlots()) {
		r.ledIdleSlot(slot, paused, halted, rv, false)
	}
	r.bgUnfinished(ctx, work, stopped)
	if stopped {
		r.log.Debug("background lane held; no background job starts", "paused", paused, "halted", halted)
		return
	}
	r.bgPaused(ctx, work, rv)
	r.bgPending(ctx, work, rv)
}

// bgUnfinished takes over or recovers the background jobs an earlier daemon left active.
func (r *Runner) bgUnfinished(ctx, work context.Context, stopped bool) {
	active, _, err := r.store.ListJobs(work, domain.JobFilter{
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting}, Lane: domain.LaneBackground, Limit: 50})
	if err != nil {
		r.log.Error("list background jobs", "error", errText(err))
		return
	}
	for _, job := range active {
		if r.bg.has(job.ID) || r.bg.count() >= r.bgSlots() {
			continue
		}
		if att := r.bgAttach(work, job); att != nil {
			r.bgSpawn(ctx, work, job, att, bgTakeOver)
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
			continue
		}
		r.bgSpawn(ctx, work, job, nil, bgRecovered)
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
		unit := ""
		if strings.HasSuffix(rec.Unit, ".service") {
			unit = rec.Unit
		}
		proc, state := r.steps.Attach(work, domain.StepHandle{Unit: unit, PID: rec.PID, Status: rec.StatusFile})
		switch state {
		case domain.StepRunning:
			r.log.Info("a running background step was found; taking it over", "job", job.ID, "step", rec.Name, "pid", rec.PID)
		case domain.StepFinished:
			r.log.Info("a background step ended while no daemon watched; reading its result", "job", job.ID, "step", rec.Name)
		default:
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
	cur := -1
	for i := range job.Run.Steps {
		rec := &job.Run.Steps[i]
		if rec.PID != 0 && rec.Out != "" {
			if r.steps.KillOrphan(work, rec.PID, rec.Out) {
				r.log.Info("killed a left-over background step process", "job", job.ID, "pid", rec.PID)
			}
			rec.PID = 0
		}
		if cur < 0 && !rec.Final() {
			cur = i
		}
	}
	final, code := domain.JobState(-1), ""
	switch {
	case job.Run.Final != "":
		final, _ = domain.ParseJobState(job.Run.Final)
		code = job.Error
	case job.CancelRequested:
		final, code = domain.JobCancelled, domain.CodeCancelled
	case cur < 0 && len(job.Run.Steps) > 0:
		// every step finished: the end state is decided without running anything
	case job.Run.Resumes >= r.cfg.MaxResumes:
		final, code = domain.JobFailed, domain.CodeTooManyResumes
	case cur >= 0 && (job.Run.Steps[cur].Outcome == domain.OutcomeRunning || job.Run.Steps[cur].Outcome == domain.OutcomeInterrupted) &&
		!r.cfg.Policy.Tools[job.Spec.Steps[cur].Tool].Resumable:
		final, code = domain.JobFailed, domain.CodeNotResumable
	}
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
func (r *Runner) bgPaused(ctx, work context.Context, rv *domain.Reservation) {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneBackground, Limit: 50})
	if err != nil {
		r.log.Error("list paused background jobs", "error", errText(err))
		return
	}
	for _, job := range jobs {
		if r.bg.has(job.ID) {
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
		if _, want, _ := r.store.GetSetting(work, keyJobResume+job.ID); !want || r.bg.count() >= r.bgSlots() || (rv != nil && rv.HoldBackground && rv.Owner != job.Owner) {
			continue
		}
		if err := r.bgUnpause(work, job); err != nil {
			r.log.Error("resume background job", "job", job.ID, "error", errText(err))
			continue
		}
		r.bgSpawn(ctx, work, job, nil, bgResumed)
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
func (r *Runner) bgPending(ctx, work context.Context, rv *domain.Reservation) {
	for ctx.Err() == nil {
		job, err := r.nextAllowed(work, domain.LaneBackground, "", rv)
		if errors.Is(err, domain.ErrNotFound) {
			return
		}
		if err != nil {
			r.log.Error("next background job", "error", errText(err))
			return
		}
		if n := r.bg.count(); n >= r.bgSlots() {
			r.log.Debug("background job waits for a free slot", "job", job.ID, "running", n, "slots", r.bgSlots())
			return
		}
		if err := r.fsm.fire(work, job.ID, domain.TriggerStart); err != nil {
			return // cancelled between the query and the start
		}
		r.bgSpawn(ctx, work, job, nil, bgNew)
	}
}

// bgMode says how a background job's goroutine begins.
type bgMode int

const (
	bgNew       bgMode = iota // a pending job, just started
	bgResumed                 // a paused job asked to go on
	bgRecovered               // a job an earlier daemon left unfinished, run again
	bgTakeOver                // a step an earlier daemon left running, taken over
)

// bgSpawn runs a background job in a goroutine of its own, registered in the lane.
func (r *Runner) bgSpawn(ctx, work context.Context, job *domain.Job, att *attachment, mode bgMode) {
	run := r.bg.add(job)
	r.bg.wg.Add(1)
	slot := run.slot
	go func() {
		defer func() {
			r.bg.remove(job.ID)
			if ctx.Err() == nil { // a stop leaves the slot as it is: the ledger's stop records it
				_, paused, _ := r.store.GetSetting(work, keyPaused)
				_, halted, _ := r.store.GetSetting(work, keyHalted)
				rv, _ := r.resv.current(work)
				r.ledIdleSlot(slot, paused, halted, rv, true)
			}
			r.bg.wakeLoop()
			r.bg.wg.Done()
		}()
		if err := r.runBackground(ctx, work, job, run, att, mode); err != nil {
			r.log.Error("background job stopped", "job", job.ID, "error", errText(err))
		}
	}()
}

// runBackground takes one background job from its start to its end state. It is runJob
// without the install and the restore.
func (r *Runner) runBackground(ctx, work context.Context, job *domain.Job, run *bgRun, att *attachment, mode bgMode) error {
	sig := r.bg.sig(run)
	if mode == bgNew {
		now := time.Now().UTC()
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
			"lane": domain.LaneBackground, "resumed": mode != bgNew}
		title := "job started "
		if mode == bgResumed {
			title = "job resumed "
		}
		r.notify(work, job.Spec.Notify.Topic, title+job.ID, body, 3)
	}
	r.log.Info("background job running", "job", job.ID, "owner", job.Owner, "mode", mode)
	if att != nil {
		r.ledJob(job, domain.UsageStep, att.step)
		r.led.TakenOver(work, r.led.slotLane(run.slot), job.ID, !att.finished)
	} else {
		r.ledJob(job, domain.UsageSetup, -1)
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
		clock := newJobClock(job, time.Now())
		outcome := r.runStep(ctx, work, job, i, clock, taken, sig)
		job.Run.RanSeconds += time.Since(clock.began).Seconds()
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
	if job.Spec.LaneName() == domain.LaneBackground {
		body["lane"] = domain.LaneBackground
	}
	return body
}

// pauseWakeJob wakes the lane of a job that was asked to pause.
func (r *Runner) pauseWakeJob(job *domain.Job) {
	if job.Spec.LaneName() == domain.LaneBackground {
		r.bg.pauseWake(job.ID)
		return
	}
	r.pauseWake()
}

// holdsJob reports whether a job's step runs now, in either lane.
func (r *Runner) holdsJob(id string) bool {
	if r.bg.has(id) {
		return true
	}
	return r.snapshot().CurrentJob == id
}
