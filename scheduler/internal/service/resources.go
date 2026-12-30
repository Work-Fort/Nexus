package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Resources: external hosts that tools require (domain/resource.go). The runner checks that
// a resource is ready before the first step that needs it, wakes it once when it is not,
// and waits for it, in parallel with the install of the job's server. A step whose tool
// exits with one of the resource's yield_exits parks its job, and the queue puts the job
// back in line by itself once the resource is back. A keepalive command keeps the resource
// awake while jobs that need it are queued or running.
//
// The commands run through the machine port (domain.ResourceCommands). What they print is
// never read: only their exit status, the time and a count are kept.

// resourceEntry is one configured resource and what the queue has seen of it.
type resourceEntry struct {
	set *domain.ResourceSettings

	mu     sync.Mutex
	seen   bool // a readiness check has run
	ready  bool // its result
	wakeAt time.Time
	// wakeRunning: the wake command runs now (at most one per resource, shared by every
	// job that waits for it); it runs in the background and a wait does not depend on it.
	wakeRunning bool
	check       *domain.ResourceRun
	wake        *domain.ResourceRun
	keep        *domain.ResourceRun
	keepOn      bool
	wakes       int
	keeps       int
	timeouts    int
	// waiters: the jobs that wait now, in this process (a job parked for the resource is
	// found in the store instead).
	waiters map[string]domain.ResourceWaiter
}

// resourceSet is the runner's resources. It is nil when none is configured.
type resourceSet struct {
	r       *Runner
	entries map[string]*resourceEntry
	names   []string
	tick    time.Duration
	wg      sync.WaitGroup
	// ctx is the daemon's: a wake command runs under it, so that a cancelled job or a paused
	// queue does not kill it (starting a host is harmless), and the daemon's end does.
	ctx context.Context
}

func newResourceSet(r *Runner) *resourceSet {
	p := r.policy()
	if p == nil || len(p.Resources) == 0 {
		return nil
	}
	rs := &resourceSet{r: r, entries: map[string]*resourceEntry{}, names: p.ResourceNames(), tick: r.cfg.ResourceTick}
	if rs.tick <= 0 {
		rs.tick = time.Second
	}
	for _, n := range rs.names {
		rs.entries[n] = &resourceEntry{set: p.Resources[n], waiters: map[string]domain.ResourceWaiter{}}
	}
	return rs
}

// start runs the loops that park, wake and keep alive; they end with ctx, and wait does
// not return before they have.
func (rs *resourceSet) start(ctx, work context.Context) {
	rs.ctx = ctx
	for _, n := range rs.names {
		e := rs.entries[n]
		rs.wg.Add(1)
		go func() { defer rs.wg.Done(); rs.parkLoop(ctx, work, e) }()
		if len(e.set.Keepalive) > 0 {
			rs.wg.Add(1)
			go func() { defer rs.wg.Done(); rs.keepLoop(ctx, work, e) }()
		}
	}
}

func (rs *resourceSet) wait() { rs.wg.Wait() }

// sleep waits for one tick, or until ctx ends; it reports whether ctx is still alive.
func (rs *resourceSet) sleep(ctx context.Context) bool {
	t := time.NewTimer(rs.tick)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
	return ctx.Err() == nil
}

// oneLine shortens an error text to one short line for the log.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// runCommand runs one of the resource's commands and says how it ended. A run that ctx cut
// short is not a result and returns nil.
func (rs *resourceSet) runCommand(ctx context.Context, e *resourceEntry, kind string, argv []string) *domain.ResourceRun {
	limit := e.set.CommandTimeout
	if kind == "wake" {
		limit = e.set.WakeTimeout
	}
	exit, err := rs.r.mach.Run(ctx, argv, limit)
	if ctx.Err() != nil {
		return nil
	}
	run := &domain.ResourceRun{At: time.Now().UTC()}
	switch {
	case err != nil:
		run.Result = domain.RunError
		rs.r.log.Warn("resource command not run", "resource", e.set.Name, "command", kind, "error", oneLine(err.Error()))
	case exit == 0:
		run.Result, run.Exit = domain.RunOK, &exit
	default:
		run.Result, run.Exit = domain.RunExit, &exit
	}
	rs.r.log.Debug("resource command", "resource", e.set.Name, "command", kind, "result", run.Result, "exit", exit)
	return run
}

// checkReady runs the readiness check and records it. A check that was cut short says nothing.
func (rs *resourceSet) checkReady(ctx context.Context, e *resourceEntry) (ready, ok bool) {
	run := rs.runCommand(ctx, e, "ready", e.set.Ready)
	if run == nil {
		return false, false
	}
	e.mu.Lock()
	changed := !e.seen || e.ready != (run.Result == domain.RunOK)
	e.seen, e.ready, e.check = true, run.Result == domain.RunOK, run
	if e.ready {
		e.wakeAt = time.Time{} // up: the next time it is down is a new episode
	}
	e.mu.Unlock()
	if changed {
		rs.r.changes.bump()
	}
	return run.Result == domain.RunOK, true
}

// startWake starts the wake command in the background, unless the resource has none, one runs
// already, or this episode's wake was started less than ready_timeout ago and the resource has
// not been seen up since. It reports whether it started one. A wait polls ready meanwhile and
// is over as soon as ready says so, whether or not the wake command has returned.
func (rs *resourceSet) startWake(e *resourceEntry) bool {
	if !e.set.HasWake() {
		return false
	}
	e.mu.Lock()
	if e.wakeRunning || (!e.wakeAt.IsZero() && time.Since(e.wakeAt) < e.set.ReadyTimeout) {
		e.mu.Unlock()
		return false
	}
	e.wakeAt, e.wakeRunning = time.Now(), true
	e.mu.Unlock()
	ctx := rs.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	rs.wg.Add(1)
	go func() {
		defer rs.wg.Done()
		run := rs.runCommand(ctx, e, "wake", e.set.Wake)
		e.mu.Lock()
		e.wakeRunning = false
		if run != nil {
			e.wake, e.wakes = run, e.wakes+1
		}
		e.mu.Unlock()
		if run != nil {
			outcome := "ok"
			if run.Result != domain.RunOK {
				outcome = "failed"
			}
			rs.r.rec.ResourceWake(e.set.Name, outcome)
			rs.r.log.Info("resource wake command ended", "resource", e.set.Name, "result", run.Result)
		}
		rs.r.changes.bump()
	}()
	rs.r.log.Info("resource wake started", "resource", e.set.Name)
	rs.r.changes.bump()
	return true
}

// wakeText says in words what the wake command did, for a job's error detail.
func (e *resourceEntry) wakeText() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case !e.set.HasWake():
		return "no wake command is configured"
	case e.wakeRunning:
		return "the wake command was still running"
	case e.wake == nil:
		return "the wake command was not run"
	case e.wake.Result == domain.RunExit && e.wake.Exit != nil:
		return fmt.Sprintf("the wake command failed (exit %d)", *e.wake.Exit)
	case e.wake.Result == domain.RunError:
		return "the wake command could not be run or ran out of time"
	}
	return "the wake command ended ok"
}

// gone records that a resource went away (a tool said so): its next wait starts a new episode.
func (rs *resourceSet) gone(name string) {
	if e := rs.entries[name]; e != nil {
		e.mu.Lock()
		e.seen, e.ready, e.wakeAt = true, false, time.Time{}
		e.mu.Unlock()
		rs.r.changes.bump()
	}
}

// waitResult is how one wait for a resource ended.
type waitResult struct {
	Outcome string // one of domain.Wait*
	Waited  time.Duration
	Checks  int
	Wakes   int
	// WakeExit: the exit status of the wake command this wait ran, when it had one.
	WakeExit *int
	// WakeFailed: the wake command this wait started ended and did not succeed.
	WakeFailed bool
}

// ensure waits until the resource is ready: it checks, runs the wake command once when it
// is not ready, and checks again every poll interval until ready_timeout. stop is asked every
// tick and ends the wait at once (and the command running) when it names a reason. who
// registers the wait in the resource's list of waiting jobs (nil: not listed).
func (rs *resourceSet) ensure(ctx context.Context, e *resourceEntry, who *domain.ResourceWaiter, stop func() string, noWake func()) waitResult {
	start := time.Now()
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var why atomic.Value
	if stop != nil {
		go func() {
			t := time.NewTicker(rs.tick)
			defer t.Stop()
			for {
				select {
				case <-wctx.Done():
					return
				case <-t.C:
					if s := stop(); s != "" {
						why.Store(s)
						cancel()
						return
					}
				}
			}
		}()
	}
	if who != nil {
		e.mu.Lock()
		e.waiters[who.Job] = *who
		e.mu.Unlock()
		rs.r.changes.bump()
		defer func() {
			e.mu.Lock()
			delete(e.waiters, who.Job)
			e.mu.Unlock()
			rs.r.changes.bump()
		}()
	}
	res := waitResult{}
	finish := func(outcome string) waitResult {
		res.Outcome, res.Waited = outcome, time.Since(start)
		// the wake command this wait started, when it has ended by now
		e.mu.Lock()
		if res.Wakes > 0 && !e.wakeRunning && e.wake != nil && !e.wake.At.Before(start) {
			res.WakeExit, res.WakeFailed = e.wake.Exit, e.wake.Result != domain.RunOK
		}
		e.mu.Unlock()
		return res
	}
	interrupted := func() waitResult {
		switch {
		case ctx.Err() != nil:
			return finish(domain.WaitStopped)
		case why.Load() == "cancelled":
			return finish(domain.WaitCancelled)
		case why.Load() == "paused":
			return finish(domain.WaitPaused)
		}
		return finish(domain.WaitStopped)
	}
	deadline := start.Add(e.set.ReadyTimeout)
	woken := false // the wake is asked for once in a wait
	for {
		ready, ok := rs.checkReady(wctx, e)
		if !ok {
			return interrupted()
		}
		res.Checks++
		if ready {
			return finish(domain.WaitReady)
		}
		if !woken && time.Now().Before(deadline) {
			woken = true
			if rs.startWake(e) {
				res.Wakes++
			} else if !e.set.HasWake() && noWake != nil {
				noWake() // one post per wait: nothing will start the host
			}
		}
		if !time.Now().Before(deadline) {
			e.mu.Lock()
			e.timeouts++
			e.wakeAt = time.Time{} // the next wait starts a new episode and wakes again
			e.mu.Unlock()
			rs.r.rec.ResourceReadyTimeout(e.set.Name)
			rs.r.log.Warn("resource not ready in time", "resource", e.set.Name, "waited_s", int(time.Since(start).Seconds()), "checks", res.Checks)
			rs.r.changes.bump()
			return finish(domain.WaitTimeout)
		}
		t := time.NewTimer(min(e.set.Poll, time.Until(deadline)))
		select {
		case <-t.C:
		case <-wctx.Done():
			t.Stop()
			return interrupted()
		}
	}
}

// ---- the wait of a job in the run path -----------------------------------------------------

// waitStop is the stop function of a job's wait: the job was cancelled, or the queue was
// paused or a pause was asked for the job.
func (r *Runner) waitStop(work context.Context, job *domain.Job) func() string {
	return func() string {
		if j, err := r.store.GetJob(work, job.ID); err == nil && j.CancelRequested {
			return "cancelled"
		}
		if _, paused, _ := r.store.GetSetting(work, keyPaused); paused {
			return "paused"
		}
		if r.pauseRequest(work, job) != nil {
			return "paused"
		}
		return ""
	}
}

// jobWaits holds the waits of one run of a job: the ones started at its start (in parallel
// with the install) and the resources found ready in this run.
type jobWaits struct {
	rs      *resourceSet
	r       *Runner
	job     *domain.Job
	stop    func() string
	work    context.Context
	why     string
	ready   map[string]bool
	pending map[string]chan waitResult
	cancel  context.CancelFunc
	ctx     context.Context
}

// newJobWaits prepares the waits of a job; nil when no resource is configured.
func (r *Runner) newJobWaits(ctx, work context.Context, job *domain.Job, why string) *jobWaits {
	if r.res == nil {
		return nil
	}
	wctx, cancel := context.WithCancel(ctx)
	return &jobWaits{rs: r.res, r: r, job: job, stop: r.waitStop(work, job), work: work, why: why, ready: map[string]bool{}, pending: map[string]chan waitResult{}, cancel: cancel, ctx: wctx}
}

// stepNames returns the resources step i needs.
func (w *jobWaits) stepNames(i int) []string {
	return w.r.policy().StepResources(w.job.Spec.Steps[i].Tool)
}

// begin starts the waits for the next unfinished step that needs a resource, at the job's
// start, so they run while the server is installed.
func (w *jobWaits) begin() {
	if w == nil {
		return
	}
	for i := range w.job.Spec.Steps {
		if i < len(w.job.Run.Steps) && w.job.Run.Steps[i].Final() {
			continue
		}
		names := w.stepNames(i)
		if len(names) == 0 {
			continue
		}
		for _, n := range names {
			w.launch(n)
		}
		return
	}
}

func (w *jobWaits) launch(name string) {
	if w.pending[name] != nil || w.ready[name] {
		return
	}
	ch := make(chan waitResult, 1)
	w.pending[name] = ch
	e := w.rs.entries[name]
	who := &domain.ResourceWaiter{Job: w.job.ID, Since: time.Now().UTC(), Why: "starting"}
	noWake := func() { w.r.notifyNoWake(w.work, w.job, name) }
	go func() { ch <- w.rs.ensure(w.ctx, e, who, w.stop, noWake) }()
}

// abort ends the waits that still run (the job ends or stops before they are needed).
func (w *jobWaits) abort() {
	if w == nil {
		return
	}
	w.cancel()
	for _, ch := range w.pending {
		<-ch
	}
	w.pending = map[string]chan waitResult{}
}

// waitVerdict is what a job's wait came to.
type waitVerdict int

const (
	waitGo        waitVerdict = iota // every resource of the step is ready
	waitTimedOut                     // one was not ready in time: the job fails
	waitCancelled                    // the job was cancelled
	waitPaused                       // the queue was paused (or a pause asked): the job is parked
	waitInterrupt                    // the daemon stops
)

// need makes sure the resources step i needs are ready: those found ready in this run are
// not looked at again, those whose wait started at the job's start are joined, the others
// are waited for here. On a timeout it sets the job's error detail and posts.
func (w *jobWaits) need(work context.Context, i int) (waitVerdict, string) {
	if w == nil {
		return waitGo, ""
	}
	for _, name := range w.stepNames(i) {
		if w.ready[name] {
			continue
		}
		w.launch(name)
		var res waitResult
		select {
		case res = <-w.pending[name]:
		default: // not ready yet: the job waits, and the lane is held for it
			w.r.ledJob(w.job, domain.UsageWaitResource, i)
			w.r.execs.leave(w.job) // a wait is in no phase
			res = <-w.pending[name]
		}
		delete(w.pending, name)
		w.job.Run.ResourceWaits = appendWait(w.job.Run.ResourceWaits, domain.ResourceWait{Resource: name, Since: time.Now().UTC().Add(-res.Waited),
			Seconds: res.Waited.Seconds(), Outcome: res.Outcome, Why: w.why, Checks: res.Checks, Wakes: res.Wakes, WakeExit: res.WakeExit})
		switch res.Outcome {
		case domain.WaitReady:
			w.ready[name] = true
		case domain.WaitTimeout:
			w.r.resourceTimedOut(work, w.job, name, res)
			return waitTimedOut, name
		case domain.WaitCancelled:
			return waitCancelled, name
		case domain.WaitPaused:
			return waitPaused, name
		default:
			return waitInterrupt, name
		}
	}
	return waitGo, ""
}

func appendWait(list []domain.ResourceWait, w domain.ResourceWait) []domain.ResourceWait {
	list = append(list, w)
	if len(list) > domain.MaxResourceWaits {
		list = list[len(list)-domain.MaxResourceWaits:]
	}
	return list
}

// waitedText says how long a wait lasted, in minutes and seconds.
func waitedText(d time.Duration) string {
	d = d.Round(time.Second)
	if d >= time.Minute {
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d s", int(d.Seconds()))
}

// resourceTimedOut records, on the job and in a post, that a resource was not ready in time.
// The queue is not halted: the next job may not need the resource.
func (r *Runner) resourceTimedOut(work context.Context, job *domain.Job, name string, res waitResult) {
	wake := r.res.entries[name].wakeText()
	job.Run.ErrorDetail = fmt.Sprintf("resource %s was not ready after waiting %s (%d checks; %s)", name, waitedText(res.Waited), res.Checks, wake)
	r.log.Warn("job failed: resource not ready", "job", job.ID, "resource", name, "waited_s", int(res.Waited.Seconds()))
	r.notify(work, job.Spec.Notify.Topic, "resource not ready "+job.ID, laneBody(map[string]any{"job": job.ID, "resource": name,
		"waited_s": int(res.Waited.Seconds()), "checks": res.Checks, "error": domain.CodeResourceUnavailable}, job), 4)
}

// notifyNoWake posts, once per wait, that the job waits for a resource that has no wake command.
func (r *Runner) notifyNoWake(work context.Context, job *domain.Job, name string) {
	r.log.Info("waiting for a resource that has no wake command", "job", job.ID, "resource", name)
	r.notify(work, job.Spec.Notify.Topic, "waiting for "+name+"; nothing configured to wake it", laneBody(map[string]any{"job": job.ID, "resource": name}, job), 3)
}

// parkForWait parks a job whose wait the paused queue stopped: it is paused with the server
// given up, and goes on by itself once the resource is ready and the queue runs again. A
// pause asked for the job itself is a plain pause.
func (r *Runner) parkForWait(work context.Context, job *domain.Job, name string) error {
	if r.pauseRequest(work, job) != nil {
		return r.pauseJob(work, job, -1)
	}
	now := time.Now().UTC()
	job.Run.Pause = &domain.PauseInfo{Mode: domain.PauseResourceWait, Server: domain.ServerYield, At: now, WaitingFor: name, WaitingSince: &now}
	job.Run.WaitingFor, job.Run.WaitingSince = name, &now
	domain.SyncWaiting(job)
	if err := r.store.UpdateJob(work, job); err != nil {
		return err
	}
	r.execs.suspend(job)
	if err := r.fsm.fire(work, job.ID, domain.TriggerPause); err != nil {
		return err
	}
	r.log.Info("job parked: the queue was paused while it waited for a resource", "job", job.ID, "resource", name)
	if job.Spec.LaneName() == domain.LaneMain {
		r.ledIdleMain(work, true)
		_, err := r.restoreIdle(work, false)
		return err
	}
	return nil
}

// ---- jobs parked for a resource -------------------------------------------------------------

// parkedFor lists the paused jobs that wait for the resource and are not asked to resume.
func (rs *resourceSet) parkedFor(work context.Context, name string) []*domain.Job {
	jobs, _, err := rs.r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Limit: 200})
	if err != nil {
		return nil
	}
	var out []*domain.Job
	for _, j := range jobs {
		if p := j.Run.Pause; p == nil || p.WaitingFor != name || j.CancelRequested {
			continue
		}
		if _, want, _ := rs.r.store.GetSetting(work, keyJobResume+j.ID); want {
			continue
		}
		out = append(out, j)
	}
	return out
}

// queueHeld reports whether the queue is paused or halted: nothing is woken or kept alive then.
func (r *Runner) queueHeld(work context.Context) bool {
	_, paused, _ := r.store.GetSetting(work, keyPaused)
	_, halted, _ := r.store.GetSetting(work, keyHalted)
	return paused || halted
}

// parkLoop wakes the resource of the jobs parked for it and puts them back in line when it
// is ready. When it is not ready in time the jobs stay paused, for a person.
func (rs *resourceSet) parkLoop(ctx, work context.Context, e *resourceEntry) {
	name := e.set.Name
	for rs.sleep(ctx) {
		if rs.r.queueHeld(work) || len(rs.parkedFor(work, name)) == 0 {
			continue
		}
		stop := func() string {
			switch {
			case rs.r.queueHeld(work):
				return "paused"
			case len(rs.parkedFor(work, name)) == 0:
				return "none"
			}
			return ""
		}
		noWake := func() {
			if parked := rs.parkedFor(work, name); len(parked) > 0 {
				rs.r.notifyNoWake(work, parked[0], name)
			}
		}
		res := rs.ensure(ctx, e, nil, stop, noWake)
		switch res.Outcome {
		case domain.WaitReady:
			for _, j := range rs.parkedFor(work, name) {
				rs.backInLine(work, j, res)
			}
		case domain.WaitTimeout:
			for _, j := range rs.parkedFor(work, name) {
				rs.waitFailed(work, j, res)
			}
		}
	}
}

// parkedWaitEnds records the end of a parked job's wait on its record.
func (rs *resourceSet) parkedWaitEnds(j *domain.Job, res waitResult, name string) {
	since := time.Now().UTC().Add(-res.Waited)
	if j.Run.WaitingSince != nil {
		since = *j.Run.WaitingSince
	}
	j.Run.ResourceWaits = appendWait(j.Run.ResourceWaits, domain.ResourceWait{Resource: name, Since: since, Seconds: time.Since(since).Seconds(),
		Outcome: res.Outcome, Why: "yield", Checks: res.Checks, Wakes: res.Wakes, WakeExit: res.WakeExit})
	j.Run.WaitingFor, j.Run.WaitingSince = "", nil
	domain.SyncWaiting(j)
	if j.Run.Pause != nil {
		j.Run.Pause.WaitingFor, j.Run.Pause.WaitingSince = "", nil
	}
}

// fresh re-reads a parked job just before it is changed; false when it is not parked any more.
func (rs *resourceSet) fresh(work context.Context, j *domain.Job) (*domain.Job, bool) {
	cur, err := rs.r.store.GetJob(work, j.ID)
	if err != nil || cur.State != domain.JobPaused || cur.CancelRequested || cur.Run.Pause == nil || cur.Run.Pause.WaitingFor == "" {
		return nil, false
	}
	return cur, true
}

// backInLine asks for the resume of a parked job whose resource is ready, as resume-job does.
func (rs *resourceSet) backInLine(work context.Context, j *domain.Job, res waitResult) {
	cur, ok := rs.fresh(work, j)
	if !ok {
		return
	}
	name := cur.Run.Pause.WaitingFor
	rs.parkedWaitEnds(cur, res, name)
	if err := rs.r.store.UpdateJob(work, cur); err != nil {
		rs.r.log.Error("resource wait: record the job", "job", cur.ID, "error", errText(err))
		return
	}
	if err := rs.r.store.SetSetting(work, keyJobResume+cur.ID, time.Now().UTC().Format(time.RFC3339)); err != nil {
		rs.r.log.Error("resource wait: resume the job", "job", cur.ID, "error", errText(err))
		return
	}
	rs.r.log.Info("resource ready: the job is back in line", "job", cur.ID, "resource", name)
	rs.r.wake()
}

// waitFailed leaves a parked job paused, for a person, after its resource was not ready in time.
func (rs *resourceSet) waitFailed(work context.Context, j *domain.Job, res waitResult) {
	cur, ok := rs.fresh(work, j)
	if !ok {
		return
	}
	name := cur.Run.Pause.WaitingFor
	rs.parkedWaitEnds(cur, res, name)
	now := time.Now().UTC()
	cur.Run.Pause.WaitFailed, cur.Run.Pause.WaitFailedAt = domain.WaitTimeout, &now
	if err := rs.r.store.UpdateJob(work, cur); err != nil {
		rs.r.log.Error("resource wait: record the job", "job", cur.ID, "error", errText(err))
		return
	}
	rs.r.log.Warn("resource not ready in time: the job stays paused for a person", "job", cur.ID, "resource", name)
	rs.r.notify(work, cur.Spec.Notify.Topic, "resource not ready "+cur.ID, laneBody(map[string]any{"job": cur.ID, "resource": name,
		"waited_s": int(res.Waited.Seconds()), "checks": res.Checks, "paused": true}, cur), 4)
}

// ---- keepalive ------------------------------------------------------------------------------

// wanted reports whether a job that needs the resource is pending, running or waiting for
// it, and the queue is not paused or halted.
func (rs *resourceSet) wanted(work context.Context, name string) bool {
	r := rs.r
	if r.queueHeld(work) {
		return false
	}
	counts, err := r.store.CountJobs(work)
	if err != nil || counts[domain.JobPending]+counts[domain.JobInstalling]+counts[domain.JobRunning]+counts[domain.JobCollecting]+counts[domain.JobPaused] == 0 {
		return false
	}
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPending, domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobPaused}, Limit: 500})
	if err != nil {
		return false
	}
	for _, j := range jobs {
		if j.State == domain.JobPaused {
			if p := j.Run.Pause; p != nil && p.WaitingFor == name && !j.CancelRequested {
				return true
			}
			continue
		}
		done := func(i int) bool { return i < len(j.Run.Steps) && j.Run.Steps[i].Final() }
		for _, n := range r.policy().JobResources(&j.Spec, done) {
			if n == name {
				return true
			}
		}
	}
	return false
}

// keepLoop runs the keepalive command every keepalive_minutes while the resource is wanted,
// once at once when it becomes wanted, and stops when it is not.
func (rs *resourceSet) keepLoop(ctx, work context.Context, e *resourceEntry) {
	var last time.Time
	var running atomic.Bool
	for rs.sleep(ctx) {
		want := rs.wanted(work, e.set.Name)
		e.mu.Lock()
		changed := e.keepOn != want
		e.keepOn = want
		e.mu.Unlock()
		if changed {
			rs.r.changes.bump()
		}
		if !want {
			last = time.Time{}
			continue
		}
		if !last.IsZero() && time.Since(last) < e.set.KeepaliveEvery || running.Load() {
			continue
		}
		last = time.Now()
		running.Store(true)
		rs.wg.Add(1)
		go func() {
			defer rs.wg.Done()
			defer running.Store(false)
			run := rs.runCommand(ctx, e, "keepalive", e.set.Keepalive)
			if run == nil {
				return
			}
			e.mu.Lock()
			e.keep, e.keeps = run, e.keeps+1
			e.mu.Unlock()
			outcome := "ok"
			if run.Result != domain.RunOK {
				outcome = "failed"
			}
			rs.r.rec.ResourceKeepalive(e.set.Name, outcome)
			rs.r.changes.bump()
		}()
	}
}

// ---- status ---------------------------------------------------------------------------------

// status describes every resource, with the jobs that wait for it: those waiting in this
// process and those parked for it.
func (rs *resourceSet) status(ctx context.Context) []domain.ResourceStatus {
	parked := map[string][]domain.ResourceWaiter{}
	if jobs, _, err := rs.r.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Limit: 200}); err == nil {
		for _, j := range jobs {
			p := j.Run.Pause
			if p == nil || p.WaitingFor == "" || j.CancelRequested {
				continue
			}
			since, why := p.At, "yielded"
			if p.WaitingSince != nil {
				since = *p.WaitingSince
			}
			if p.Mode == domain.PauseResourceWait {
				why = "paused"
			}
			parked[p.WaitingFor] = append(parked[p.WaitingFor], domain.ResourceWaiter{Job: j.ID, Since: since, Why: why})
		}
	}
	tools := map[string][]string{}
	for _, t := range sortedToolNames(rs.r.policy()) {
		for _, n := range rs.r.policy().StepResources(t) {
			tools[n] = append(tools[n], t)
		}
	}
	out := make([]domain.ResourceStatus, 0, len(rs.names))
	for _, n := range rs.names {
		e := rs.entries[n]
		e.mu.Lock()
		st := domain.ResourceStatus{Name: n, State: domain.ResourceUnknown, LastCheck: e.check, LastWake: e.wake, LastKeepalive: e.keep, HasWake: e.set.HasWake(),
			Keepalive: len(e.set.Keepalive) > 0, KeepaliveActive: e.keepOn, Wakes: e.wakes, Keepalives: e.keeps, ReadyTimeouts: e.timeouts,
			ReadyTimeoutMin: int(e.set.ReadyTimeout / time.Minute), PollSeconds: int(e.set.Poll / time.Second), Tools: tools[n], Waiting: []domain.ResourceWaiter{}}
		switch {
		case !e.seen:
		case e.ready:
			st.State = domain.ResourceReady
		case e.wakeRunning || (e.set.HasWake() && !e.wakeAt.IsZero() && time.Since(e.wakeAt) < e.set.ReadyTimeout):
			st.State = domain.ResourceWaking
		default:
			st.State = domain.ResourceNotReady
		}
		for _, w := range e.waiters {
			st.Waiting = append(st.Waiting, w)
		}
		e.mu.Unlock()
		st.Waiting = append(st.Waiting, parked[n]...)
		sort.Slice(st.Waiting, func(i, j int) bool {
			if !st.Waiting[i].Since.Equal(st.Waiting[j].Since) {
				return st.Waiting[i].Since.Before(st.Waiting[j].Since)
			}
			return st.Waiting[i].Job < st.Waiting[j].Job
		})
		out = append(out, st)
	}
	return out
}

func sortedToolNames(p *domain.Policy) []string {
	out := make([]string, 0, len(p.Tools))
	for n := range p.Tools {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// annotate sets WaitingFor and WaitingSince on the jobs that wait in this process (a job
// parked for a resource carries them on its record already).
func (rs *resourceSet) annotate(jobs ...*domain.Job) {
	if rs == nil {
		return
	}
	for _, j := range jobs {
		if j == nil || j.WaitingFor != "" {
			continue
		}
		for _, n := range rs.names {
			e := rs.entries[n]
			e.mu.Lock()
			w, ok := e.waiters[j.ID]
			e.mu.Unlock()
			if ok {
				since := w.Since
				j.WaitingFor, j.WaitingSince = n, &since
				break
			}
		}
	}
}
