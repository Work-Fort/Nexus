package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Runner works through the queue: one job at a time, in priority order.
type Runner struct {
	// buildsBoot is the bootstrap builds block, whose allowed_volumes are checked again when a
	// build step starts.
	buildsBoot atomic.Pointer[config.BuildsConfig]
	// gpuNow: the clock of the GPU status reading's cache (gpuClock); nil: the system's.
	gpuNow func() time.Time
	// pol is the live policy, shared with the Service; ReloadPolicy swaps it (policy.go).
	pol *atomic.Pointer[domain.Policy]
	// admitMu: a member's admission of a placed job and the lanes' decisions to start a job
	// take it, so each sees the other's claim (cluster_member.go). placed holds the claims of
	// admitted jobs until they start.
	admitMu sync.Mutex
	placed  placedClaims
	// head: a cluster head's placement loop and line to its members (nil: not a head).
	head *clusterHead
	// held: the words of the cluster hold that holds this machine now (cluster_hold_member.go).
	held heldFor
	// preempt pauses the preemptible builds a cluster hold may take (Service.preemptFor); the
	// runner asks again while the hold drains, since a build between steps cannot be paused yet.
	preempt func(context.Context, *domain.Job)
	// linkOverlay overlays live RDMA link health onto the configured cluster.links
	// (Service.EffectiveLinks); nil: the configured links as written.
	linkOverlay func([]domain.ClusterPair) []domain.ClusterPair
	// holdBook: one writer at a time of the cluster jobs' hold records (cluster_hold_head.go).
	holdBook holdBook
	cfg      Config
	store    domain.Store
	mach     domain.Machine
	gpuc     domain.GPUClocker // the GPU clocks; the "none" adapter while the feature is off
	srv      domain.ModelServer
	note     domain.Notifier
	events   *jobEvents // job events for webhook subscribers (a no-op without a sink)
	steps    domain.StepRunner
	inv      rootdomain.InventoryProvider // the host's devices and capabilities (nil: none known)
	// hw: the node's hardware claim ledger shared with the VM service (nil: none).
	hw    *rootdomain.HardwareClaimLedger
	spans domain.SpanSource
	fsm   *transitions
	execs *executions // the record of each job's executions (executions.go)
	log   *slog.Logger
	rec   domain.Recorder

	// remoteDevices: the bridge holding the jobs' remote device leases (nil: none).
	remoteDevices rootdomain.RemoteDeviceManager
	// attemptNetNS returns the network namespace a job attempt bridged to
	// devices other nodes own runs in ("" when none; nil: never).
	attemptNetNS func(jobID string) string
	// attempts: the prepared job attempts, failed closed when expired and
	// ended when the runner stops; nil: none.
	attempts *jobAttempts

	wakeCh   chan struct{}
	cancelCh chan string
	pauseCh  chan struct{} // a pause of the running job was asked for or withdrawn
	changes  *Changes
	// bg is the background lane: the jobs that run beside the main job (see background.go).
	// bl is the build lane (nil without builds; see build.go), builds its state.
	bg     *backgroundLane
	bl     *backgroundLane
	builds *buildState
	// holds: what keeps jobs and builds waiting for memory or a quiet job (see claims.go)
	holds holds
	// artifacts: the results' reader, which also removes the artifacts the retention ends;
	// swept: when the retention last looked (owned by the build lane's loop)
	artifacts domain.OutputStore
	swept     time.Time

	mu  sync.Mutex
	cur domain.QueueState // CurrentJob, CurrentState, CurrentStep, CurrentSince only
	// the unit's sha256 as last read while no job ran (see observeUnit)
	seenSHA     string
	seenFirst   time.Time
	seenChecked time.Time
	seenBusy    bool
	seenReadAt  time.Time // when a reading last completed (or, while a job runs, was not needed)

	// owned by the Run goroutine
	ms       domain.MachineState
	baseline string
	att      *attachment // a step an earlier daemon started, to be taken over
	unpaused string      // the job that was just taken back from a pause
	// keepStopped: companion units a restore of the baseline leaves stopped, because the
	// job being installed wants them so
	keepStopped []string
	left        atomic.Bool // a main step was left running when the runner stopped
	// sweepNext: an unhalt asked for the engine's containers to be removed before anything runs
	sweepNext atomic.Bool
	// lookalikeSeen: containers that run an engine's image without being the queue's, reported once
	lookalikeSeen map[string]bool

	// gpu: the GPU clocks (see gpuclocks.go).
	gpu gpuState

	// stopJob: this stop was asked to end the running job too (see Service.StopDaemon).
	stopJob atomic.Bool
	// resv is the main-lane reservation (shared with the service).
	resv *reserver
	// disk watches the volumes and guards the steps that declare a disk need.
	disk *diskWatch
	tier *tierer
	// res: the resources tools may require (see resources.go); nil when none is configured.
	res *resourceSet
	// led records what each lane does, as it happens (see ledger.go).
	led *Ledger
	// heldBy: the paused job that holds the server, as the last look at the paused jobs found
	// it (owned by the Run goroutine).
	heldBy *domain.Job
	// beats: the heartbeats of the leases this machine holds for peers (see lease.go);
	// probe looks at a worker's port; wk is the head's side of a job with a worker.
	beats leaseBeats
	probe domain.NetProbe
	wk    *workers
	// start holds the readings start_when expressions are given, and what they said last;
	// peerLine reads the peers for it.
	start    startState
	peerLine domain.WorkerPeers
	// deferrals: the last verdict of leaseDeferred for each pending lease (see lease.go).
	deferrals deferralMemo
	// rebooted is true when /proc/sys/kernel/random/boot_id changed since the previous Run.
	rebooted bool
}

func (r *Runner) bootID() string {
	if r.cfg.BootIDFn != nil {
		return strings.TrimSpace(r.cfg.BootIDFn())
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// attachment is a step that an earlier daemon started and that is still running, or ended
// while no daemon watched.
type attachment struct {
	job  string
	step int
	proc domain.StepProcess
	// finished: the step had ended while no daemon watched (else it was still running)
	finished bool
}

// outcomeLeft is what runStep returns when the runner stops and leaves the step running
// for the next daemon. It is never stored: the step's record keeps saying "running".
const outcomeLeft = "left_running"

// leaveSteps reports whether a stop of the runner leaves a running step alone.
func (r *Runner) leaveSteps() bool {
	return r.cfg.KeepStepOnStop && r.steps.Detached() && !r.stopJob.Load()
}

// leaveStep is leaveSteps for one step: a running cloud step is always left, whatever
// KeepStepOnStop says, because stopping the daemon must not cost a resubmission; the
// task's run timeout and start deadline bound it.
func (r *Runner) leaveStep(rec *domain.StepResult) bool {
	if domain.IsCloudStepUnit(rec.Unit) {
		return !r.stopJob.Load()
	}
	return r.leaveSteps()
}

// attachUnit is the unit name a takeover passes to Attach: a systemd unit or a cloud
// step's unit; any other name is blanked.
func attachUnit(unit string) string {
	if strings.HasSuffix(unit, ".service") || domain.IsCloudStepUnit(unit) {
		return unit
	}
	return ""
}

// now is the runner's clock (Config.Now, else the system's).
// clusterLinks is the head's link graph with live RDMA health overlaid.
func (r *Runner) clusterLinks() []domain.ClusterPair {
	if r.head == nil {
		return nil
	}
	if r.linkOverlay != nil {
		return r.linkOverlay(r.head.set.Links)
	}
	return r.head.set.Links
}

func (r *Runner) now() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now()
	}
	return time.Now()
}

func newRunner(cfg Config, d Deps, fsm *transitions) *Runner {
	if d.Recorder == nil {
		d.Recorder = domain.NoRecorder{}
	}
	if d.GPU == nil {
		d.GPU = noClocks{}
	}
	r := &Runner{gpuc: d.GPU, rec: d.Recorder, cfg: cfg, store: d.Store, mach: d.Machine, srv: d.Server, note: d.Notifier, steps: d.Steps, inv: d.Inventory, probe: d.Probe,
		spans: d.Spans, fsm: fsm, log: d.Log, wakeCh: make(chan struct{}, 1), cancelCh: make(chan string, 16), pauseCh: make(chan struct{}, 1),
		peerLine: d.Peers, bg: newBackgroundLane(domain.LaneBackground), led: newLedger(d.Store, cfg.MachineName, cfg.Now, d.Log)}
	r.execs = newExecutions(d.Store, cfg.MachineName, r.now, d.Log)
	r.hw = d.HardwareClaims
	r.syncHardwareUsable()
	if m := r.policy().Memory; m != nil && r.hw != nil {
		_ = r.reserveJobClaim(mainLaneClaimID, m.BaselineGiB) // the idle main lane holds the baseline server's claim
	}
	if r.hw != nil {
		// a VM that stops (or starts) changes what the node can take: jobs held for its
		// memory, its devices or the machine look again
		r.hw.OnChange(func([]rootdomain.HardwareClaimSummary) { r.wake() })
	}
	r.led.onClose = func(iv domain.UsageInterval) {
		if iv.EndMS != nil && *iv.EndMS > iv.StartMS {
			lane := iv.Lane
			r.rec.LaneTime(iv.Machine, lane, string(domain.ClassOf(iv.Kind)), iv.Kind, float64(*iv.EndMS-iv.StartMS)/1000)
		}
	}
	r.pol = new(atomic.Pointer[domain.Policy])
	r.pol.Store(cfg.Policy)
	r.artifacts = d.Outputs
	r.head = newClusterHead(cfg.Policy.Cluster, d.Cluster)
	if cfg.Policy.Builds != nil {
		r.bl = newBackgroundLane(domain.LaneBuild)
		r.builds = newBuildState(cfg, d, r)
	}
	r.led.energy = newEnergySampler(d.Energy, d.Store, cfg.MachineName, cfg.Now, cfg.Usage.EnergySample, cfg.Usage.EnergyTimeout, d.Log)
	if r.led.energy != nil {
		r.led.energy.rec = d.Recorder
	}
	return r
}

// wake tells both lanes that the queue changed.
func (r *Runner) wake() {
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
	r.bg.wakeLoop()
	r.bl.wakeLoop()
}

// SetClusterHeadActive toggles active placement/mirroring on a dynamic cluster head.
func (r *Runner) SetClusterHeadActive(on bool) {
	if r == nil || r.head == nil {
		return
	}
	r.head.setActive(on)
}

func (r *Runner) pauseWake() {
	select {
	case r.pauseCh <- struct{}{}:
	default: // the stored request is read at every guard poll
	}
}

func (r *Runner) cancel(id string) {
	if r.bg.cancel(id) || r.bl.cancel(id) {
		return
	}
	select {
	case r.cancelCh <- id:
	default: // the persisted flag is read before each step
	}
}

func (r *Runner) snapshot() domain.QueueState {
	r.mu.Lock()
	q := r.cur
	r.mu.Unlock()
	if q.CurrentSince != nil {
		q.ElapsedSeconds = time.Since(*q.CurrentSince).Round(time.Second).Seconds()
	}
	q.Background = r.bg.snapshot()
	q.Builds = r.bl.snapshot()
	return q
}

func (r *Runner) setCurrent(job, state, step string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.changes.bump()
	if job == "" {
		r.cur = domain.QueueState{}
		r.seenChecked = time.Time{} // read the unit again at the next question
		return
	}
	if r.cur.CurrentJob != job {
		now := time.Now().UTC()
		r.cur.CurrentSince = &now
	}
	r.cur.CurrentJob, r.cur.CurrentState, r.cur.CurrentStep = job, state, step
}

// observeUnit reads the unit's sha256 when no job runs and the last reading is older than
// the check interval. The background refresher calls it (see readings.go), never a status
// request. It is a read only: it informs the status and nothing else. The
// rules about a unit someone else changed are applied where they always were, when a job
// is about to run.
func (r *Runner) observeUnit(ctx context.Context) {
	if r.cfg.UnitCheck <= 0 || r.cfg.BaselineUnmanaged {
		return
	}
	r.mu.Lock()
	if r.cur.CurrentJob != "" {
		r.seenReadAt = time.Now() // nothing to read while a job runs: the last reading is not old
	}
	skip := r.cur.CurrentJob != "" || r.seenBusy || time.Since(r.seenChecked) < r.cfg.UnitCheck
	if !skip {
		r.seenBusy, r.seenChecked = true, time.Now()
	}
	r.mu.Unlock()
	if skip {
		return
	}
	read, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	sha, err := r.mach.UnitSHA(read)
	cancel()
	r.mu.Lock()
	r.seenBusy = false
	changed := err == nil && sha != r.seenSHA
	if err == nil {
		r.seenReadAt = time.Now()
	}
	if changed {
		r.seenSHA, r.seenFirst = sha, time.Now().UTC()
	}
	r.mu.Unlock()
	if err != nil {
		r.log.Debug("read the unit's sha256 for the status", "error", err)
	}
	if changed {
		r.changes.bump()
	}
}

// seenUnit returns the sha256 observeUnit last read ("" when none) and when that value was
// first seen.
func (r *Runner) seenUnit() (string, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seenSHA, r.seenFirst
}

// idle waits for the idle interval, a wake-up, or the stop.
func (r *Runner) idle(ctx context.Context) {
	r.observeUnit(ctx)
	t := time.NewTimer(r.cfg.IdlePoll)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.wakeCh:
	case <-ctx.Done():
	}
}

// Run works through the queue until ctx is cancelled. On the way out it stops the current
// step and restores the baseline unit. A fatal error does not end Run: it sets the halt
// flag, posts an urgent notification, and the runner waits until the flag is cleared.
func (r *Runner) Run(ctx context.Context) {
	work := context.WithoutCancel(ctx) // restores and bookkeeping must finish after a stop
	var err error
	if r.ms, err = loadMachineState(work, r.store); err != nil {
		r.log.Error("load machine state", "error", err)
	}
	if curBoot := r.bootID(); curBoot != "" {
		prevBoot, _, _ := r.store.GetSetting(work, keyBootID)
		if prevBoot != "" && prevBoot != curBoot {
			r.rebooted = true
			r.log.Warn("host reboot detected; interrupted non-reentrant jobs will not auto-resume", "prev_boot", prevBoot, "cur_boot", curBoot)
		}
		if curBoot != prevBoot {
			if serr := r.store.SetSetting(work, keyBootID, curBoot); serr != nil {
				r.log.Warn("persist boot id", "error", serr)
			}
		}
	}
	if hb, err := r.store.UsageLastHeartbeat(work); err == nil {
		r.execs.heartbeat = hb // before this daemon's own replaces it
	}
	if rep := usageBackfillOnce(work, r.store, r.cfg.Usage, r.cfg.MachineName, r.bgSlots(), r.now(), r.log); rep != nil {
		r.led.adopt = rep.Open
	}
	r.led.Start(work, r.bgSlots(), r.buildSlots())
	defer r.led.Stop(work)
	// Stopping the runner ends every prepared job attempt, so no attempt's network
	// namespace or remote leases outlive it. (Deferred before helpers.Wait: runs after it.)
	defer r.attempts.endAll("runner stopping")
	// The helper goroutines use the store; Run returns only after they have, so the caller
	// can close the store as soon as Run returns. (Deferred after led.Stop: runs before it.)
	var helpers sync.WaitGroup
	defer helpers.Wait()
	helpers.Go(func() { r.led.Heartbeat(ctx, r.cfg.Usage.heartbeat()) })
	helpers.Go(func() { r.led.energy.run(ctx) })
	helpers.Go(func() { r.idleWatch(ctx) })
	// job events a stop kept from being queued go out before anything else moves; those a
	// failure keeps back later are tried again in the background
	if _, err := r.events.reconcile(work, true); err != nil {
		r.log.Warn("job events not caught up on start; trying again later", "error", err)
	}
	retryEvery := r.cfg.EventRetry
	if retryEvery <= 0 {
		retryEvery = eventRetryEvery
	}
	helpers.Go(func() { r.events.retry(ctx, retryEvery) })
	r.log.Info("runner started")
	r.engineStartup(work)
	r.tier.recover(work) // what a stop in the middle of a move left, before any job starts
	helpers.Go(func() { r.disk.run(ctx, r.cfg.IdlePoll) })
	if r.res != nil {
		r.res.start(ctx, work)
	}
	if r.wk != nil {
		helpers.Go(func() { r.wk.run(ctx, work) })
	}
	if r.head != nil {
		helpers.Go(func() { r.clusterRun(ctx, work) })
	}
	r.gpuStart(work)
	// A step an earlier daemon left running comes first, whatever else is set: it is
	// taken over as it is, and the model server is not touched. After a host reboot, stale
	// PIDs from the previous kernel never reattach.
	var job *domain.Job
	if !r.rebooted {
		job = r.reattach(work)
	}
	// clocks still marked as applied by a daemon that ended: kept while their step runs,
	// else put back now
	if err := r.gpuRecover(work); err != nil {
		r.halt(work, err)
	}
	// The background lane starts before a taken-over main job runs: runJob returns only when
	// that job ends, and the lane must not wait for it.
	bgDone := make(chan struct{})
	go func() { defer close(bgDone); r.bgLoop(ctx, work, r.bg) }()
	blDone := make(chan struct{})
	if r.bl != nil {
		r.buildStartup(work) // what an earlier daemon left in the workspace root, before a build starts
		go func() { defer close(blDone); r.bgLoop(ctx, work, r.bl) }()
	} else {
		close(blDone)
	}
	if job != nil {
		if err := r.runJob(ctx, work, job, true); err != nil {
			r.halt(work, err)
		}
	}
	for ctx.Err() == nil {
		if _, halted, _ := r.store.GetSetting(work, keyHalted); halted {
			r.ledIdleMain(work, false)
			r.idle(ctx) // wait for "unhalt"; the API stays up meanwhile
			continue
		}
		// an unhalt after a container that would not go: the removal is tried again first
		if r.sweepNext.Swap(false) {
			if err := r.engineSweep(work, ""); err != nil {
				r.halt(work, err)
				continue
			}
		}
		worked, err := r.iterate(ctx, work)
		if err != nil {
			r.halt(work, err)
			continue
		}
		if !worked {
			r.idle(ctx)
		}
	}
	<-bgDone
	<-blDone
	if r.res != nil {
		r.res.wait()
	}
	r.bg.wait() // background jobs end (their steps are stopped or left) before the restore
	r.bl.wait()
	if r.left.Load() {
		r.log.Info("runner stopped; the running step is left for the next daemon to take over")
		return
	}
	if _, held, _, _ := r.pausedJobs(work, false, nil); held {
		r.log.Info("runner stopped; a paused job holds the server, so the variant stays installed")
		return
	}
	if _, halted, _ := r.store.GetSetting(work, keyHalted); !halted {
		if _, err := r.restoreIdle(work, false); err != nil {
			r.halt(work, err)
		}
	}
	r.log.Info("runner stopped")
}

// iterate does one unit of work. It reports whether it ran a job.
func (r *Runner) iterate(ctx, work context.Context) (bool, error) {
	r.sweepDependencies(work)
	_, queuePaused, err := r.store.GetSetting(work, keyPaused)
	if err != nil {
		return false, err
	}
	// A reservation keeps the main lane for one owner: other owners' jobs stay waiting. It
	// only changes which job starts next; a paused or halted queue stays so.
	rv, err := r.resv.current(work)
	if err != nil {
		return false, err
	}
	// Paused jobs: a cancelled one is finished here; one asked to resume runs next (not
	// while the queue itself is paused); one that holds the server keeps every other job
	// waiting and the variant installed.
	//
	// A job that yielded the server gave its turn away: asked to resume, it waits in the
	// order like a pending job (priority, position, submit time) and runs when it is first.
	if err := r.releaseHeld(work); err != nil {
		return false, err
	}
	resume, held, yielded, err := r.pausedJobs(work, !queuePaused, rv)
	if err != nil {
		return false, err
	}
	if queuePaused {
		if held {
			r.ledHeld(work)
			return false, nil
		}
		_, err := r.restoreIdle(work, false)
		r.ledIdleMain(work, false)
		return false, err
	}
	if err := r.gpuPending(work); err != nil {
		return false, err
	}
	job, err := r.recover(work)
	if err != nil {
		return false, err
	}
	if job != nil {
		return true, r.runJob(ctx, work, job, true)
	}
	if resume != nil {
		if err := r.unpause(work, resume); err != nil {
			return false, err
		}
		return true, r.runJob(ctx, work, resume, true)
	}
	if held {
		r.ledHeld(work)
		return false, nil
	}
	job, err = r.nextAllowed(work, domain.LaneMain, installedKey(r.ms), rv)
	if back := firstOf(yielded, installedKey(r.ms)); back != nil && (job == nil || back.Spec.Server.Worker != nil || domain.RunsBefore(back, job, installedKey(r.ms))) {
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return false, err
		}
		if err := r.unpause(work, back); err != nil {
			return false, err
		}
		return true, r.runJob(ctx, work, back, true)
	}
	if errors.Is(err, domain.ErrNotFound) {
		// The queue is empty: the machine goes to its idle configuration and stays there.
		_, err := r.restoreIdle(work, false)
		r.ledIdleMain(work, false)
		return false, err
	}
	if err != nil {
		return false, err
	}
	return true, r.runJob(ctx, work, job, false)
}

// halt records a fatal error. Unless someone else changed the unit, it tries once more to
// leave the baseline in place.
func (r *Runner) halt(work context.Context, err error) {
	code := domain.CodeRemoteError
	var fatal *domain.FatalError
	if errors.As(err, &fatal) {
		code = fatal.Code
	}
	detail := haltDetailOf(err)
	// whatever the code, the engine goes first: nothing may leave two servers for the port
	if eerr := r.stopEngine(work); eerr != nil {
		r.log.Error("the engine could not be stopped after the fatal error", "error", errText(eerr))
		// an engine that did not stop, or a container that cannot be removed, is the thing to
		// look at, whatever halted the queue: it may still hold memory, so the halt holds every lane
		var stuck *domain.FatalError
		if errors.As(eerr, &stuck) && (stuck.Code == domain.CodeEngineStopFailed || stuck.Code == domain.CodeEngineStop) {
			code, detail = stuck.Code, stuck.Detail
		}
	}
	if code != domain.CodeForeignUnit {
		if _, rerr := r.restoreBaseline(work, true); rerr == nil {
			r.log.Info("baseline is in place after the fatal error")
		}
	}
	if r.gpuMark() != nil && code != domain.CodeGPURestore {
		if rerr := r.gpuRestore(work); rerr == nil {
			r.log.Info("GPU clocks are restored after the fatal error")
		}
	}
	r.log.Error("runner halted", "code", code, "cause", errText(err))
	if serr := r.store.SetSetting(work, keyHalted, code); serr != nil {
		r.log.Error("set halt flag", "error", serr)
	}
	if serr := r.store.SetSetting(work, keyHaltedDetail, detail); serr != nil {
		r.log.Error("set halt detail", "error", serr)
	}
	r.setCurrent("", "", "")
	body := map[string]any{"error": code, "installed_job": r.ms.InstalledJob, "dirty": r.ms.Dirty}
	if detail != "" {
		body["error_detail"] = detail
	}
	r.notify(work, r.policy().DefaultTopic, "HALTED "+code, body, 5)
}

// errText keeps machine errors short for the log: they never hold experiment output, but
// they may hold remote stderr.
func errText(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (r *Runner) notify(ctx context.Context, topic, title string, body map[string]any, prio int) {
	n := domain.Notification{Topic: topic, Title: domain.SafeTitle("nexus " + title), Priority: prio, Body: domain.SafeBody(body)}
	if err := r.note.Notify(ctx, n); err != nil {
		r.log.Warn("notification not queued", "title", n.Title, "error", err)
	}
}

func (r *Runner) saveMS(ctx context.Context) error {
	b, err := json.Marshal(r.ms)
	if err != nil {
		return err
	}
	return r.store.SetSetting(ctx, keyMachine, string(b))
}

func fatal(code string) error { return &domain.FatalError{Code: code} }

// remoteKind says whether the installed unit is the baseline or a variant this runner
// installed. Anything else means someone else changed it: the runner must not touch it.
func (r *Runner) remoteKind(ctx context.Context) (kind, sha string, err error) {
	sha, err = r.mach.UnitSHA(ctx)
	if err != nil {
		return "", "", err
	}
	if sha == r.cfg.BaselineSHA {
		return "baseline", sha, nil
	}
	for _, s := range r.ms.Ours {
		if s == sha {
			return "variant", sha, nil
		}
	}
	return "", sha, fatal(domain.CodeForeignUnit)
}

// baselineText returns the baseline unit text, taking (or checking) the backup on the way.
func (r *Runner) baselineText(ctx context.Context) (string, error) {
	if r.baseline != "" {
		return r.baseline, nil
	}
	kind, _, err := r.remoteKind(ctx)
	if err != nil {
		return "", err
	}
	if kind == "baseline" {
		if err := r.mach.BackupUnit(ctx); err != nil {
			return "", err
		}
	}
	if sha, err := r.mach.BackupSHA(ctx); err != nil {
		return "", err
	} else if sha != r.cfg.BaselineSHA {
		return "", fatal(domain.CodeBackupMismatch)
	}
	text, err := r.mach.ReadBackup(ctx)
	if err != nil {
		return "", err
	}
	if domain.SHA256Text(text) != r.cfg.BaselineSHA {
		return "", fatal(domain.CodeBackupRead)
	}
	if err := r.store.SetSetting(ctx, keyBaseline, text); err != nil {
		return "", err
	}
	r.baseline = text
	return text, nil
}

// waitHealth waits for the model server to answer. It returns a short reason when it does
// not, and ctx's error when an abortable wait is stopped.
func (r *Runner) waitHealth(ctx, work context.Context, abortable bool) (string, error) {
	deadline := time.Now().Add(r.cfg.HealthTimeout)
	for time.Now().Before(deadline) {
		if r.srv.Healthy(work) {
			return "", nil
		}
		if state, err := r.mach.ServiceState(work); err == nil && state == "failed" {
			return domain.CodeServiceFailed, nil
		}
		t := time.NewTimer(r.cfg.HealthPoll)
		if abortable {
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return "", ctx.Err()
			}
		} else {
			<-t.C
		}
	}
	return domain.CodeHealthTimeout, nil
}

func (r *Runner) journal(ctx context.Context, since string) domain.JournalCounts {
	j, err := r.mach.Journal(ctx, since)
	if err != nil {
		return domain.JournalCounts{Counts: map[string]int{}, Error: "journal_unreadable"}
	}
	if j.Counts == nil {
		j.Counts = map[string]int{}
	}
	return j
}

// install makes the server run the job's configuration, restarting it only when the
// configuration differs from what is installed.
func (r *Runner) install(ctx, work context.Context, job *domain.Job) error {
	if job.Spec.Server.Engine != "" {
		return r.installEngine(ctx, work, job)
	}
	// an engine left by an earlier job is gone before anything starts the baseline server
	if err := r.stopEngine(work); err != nil {
		return err
	}
	if r.cfg.BaselineUnmanaged {
		if job.Spec.Server.Stopped {
			job.Run.ServerFlags = "stopped"
		} else {
			job.Run.ServerFlags = "unmanaged"
		}
		return r.stopForJob(work, job)
	}
	base, err := r.baselineText(work)
	if err != nil {
		return err
	}
	text, err := domain.RenderUnit(base, job.Spec.Server)
	if err != nil {
		return &domain.JobFailure{Code: domain.CodeInvalidJob}
	}
	sum, err := domain.SummarizeUnit(text)
	if err != nil {
		return &domain.JobFailure{Code: domain.CodeInvalidJob}
	}
	target := domain.SHA256Text(text)
	run := &job.Run
	run.ServerSHA, run.ServerFlags = target, sum.ServerFlags
	if job.Spec.Server.Stopped {
		run.ServerFlags = "stopped"
		return r.stopForJob(work, job)
	}
	// The image the unit names, as the machine's store has it now. A locally built image
	// is never pulled: when it is not there the job fails before anything is touched.
	imageID, err := r.mach.ImageID(work, sum.Image)
	if err != nil {
		return err
	}
	if job.Spec.Server.ImageName != "" && imageID == "" {
		return &domain.JobFailure{Code: domain.CodeImageAbsent}
	}
	rebuilt := false
	defer func() {
		// what is installed now, for the status and the metrics
		if cur, err := r.mach.UnitSHA(work); err == nil && cur != r.ms.InstalledSHA {
			r.ms.InstalledSHA = cur
			_ = r.saveMS(work)
		}
	}()
	_, cur, err := r.remoteKind(work)
	if err != nil {
		return err
	}
	restarted := false
	switch {
	case target == r.cfg.BaselineSHA:
		r.leaveState(work, job.ID)
		// the baseline unit, but this job may want companion units stopped: those that
		// are stopped already stay so
		r.keepStopped = job.Spec.Server.StoppedCompanions()
		restarted, err = r.restoreBaseline(work, true)
		r.keepStopped = nil
		if err != nil {
			return err
		}
	case cur == target && !r.ms.DirtyRestart && r.srv.Healthy(work) && (imageID == "" || r.ms.ImageID == "" || imageID == r.ms.ImageID):
		// already installed and answering, from the image the tag still names: no restart
		if r.ms.State != "" {
			r.leaveState(work, job.ID)
			r.ms.InstalledJob, r.ms.InstalledKey = job.ID, job.ServerKey
			if err := r.saveMS(work); err != nil {
				return err
			}
		}
	default:
		if job.Spec.Server.ImageTag != "" && imageID == "" {
			return &domain.JobFailure{Code: domain.CodeImageMissing}
		}
		// The same unit, but its tag was built again since the server was started: the
		// server runs the old image, so this is not the same configuration.
		rebuilt = cur == target && !r.ms.DirtyRestart && imageID != "" && r.ms.ImageID != "" && imageID != r.ms.ImageID
		if rebuilt {
			r.log.Info("the image tag was rebuilt since the server was started: restarting", "job", job.ID, "was", short(r.ms.ImageID), "now", short(imageID))
		}
		// Remember the variant as ours before writing it, so a crash right after the write
		// still recognises the unit.
		r.remember(target)
		r.leaveState(work, job.ID)
		r.ms.Dirty, r.ms.DirtyRestart, r.ms.InstalledJob, r.ms.InstalledKey = true, true, job.ID, job.ServerKey
		r.ms.ImageID = imageID
		if err := r.saveMS(work); err != nil {
			return err
		}
		if err := r.mach.WriteUnit(work, text, domain.VolumeDirs(job.Spec.Server)); err != nil {
			return err
		}
		if sha, err := r.mach.UnitSHA(work); err != nil {
			return err
		} else if sha != target {
			return &domain.JobFailure{Code: domain.CodeInstallSHA}
		}
		since, err := r.mach.Now(work)
		if err != nil {
			return err
		}
		r.openJournalWindow(work, job, since, true)
		restartBegan := time.Now()
		if err := r.mach.RestartService(work); err != nil {
			return err
		}
		// companion units are settled after the variant is installed and before the wait
		// for the server: one that locks memory for another model must be gone by then
		if err := r.companions(work, job.Spec.Server.StoppedCompanions()); err != nil {
			return err
		}
		why, err := r.waitHealth(ctx, work, true)
		if err != nil {
			return err
		}
		if why != "" {
			r.rec.ServerRestart(why, 0)
			return &domain.JobFailure{Code: why}
		}
		if got, err := r.srv.Props(work); err == nil && sum.Sessions > 0 && sum.Context > 0 &&
			(got.TotalSlots != sum.Sessions || got.NCtx != sum.Context) {
			r.rec.ServerRestart(domain.CodePropsMismatch, 0)
			return &domain.JobFailure{Code: domain.CodePropsMismatch} // the server that answered is not running this unit
		}
		r.rec.ServerRestart("ok", time.Since(restartBegan).Seconds())
		r.ms.DirtyRestart, r.ms.ServerStopped, r.ms.Configured, r.ms.Since = false, false, r.journal(work, since).Configured, since
		if err := r.saveMS(work); err != nil {
			return err
		}
		restarted = true
	}
	if r.ms.ImageID == "" && imageID != "" {
		// not started by this runner: what the tag names now is the best that is known
		r.ms.ImageID = imageID
		if err := r.saveMS(work); err != nil {
			return err
		}
	}
	run.ImageID, run.ImageRebuilt = r.ms.ImageID, rebuilt
	// also where nothing was restarted (the unit was installed already, or it is the baseline)
	if err := r.companions(work, job.Spec.Server.StoppedCompanions()); err != nil {
		return err
	}
	run.Restarted, run.Configured, run.StoppedCompanions = restarted, r.ms.Configured, job.Spec.Server.StoppedCompanions()
	if p, err := r.srv.Props(work); err == nil {
		run.Props = &p
	}
	if run.Since == "" {
		if restarted && r.ms.Since != "" {
			run.Since = r.ms.Since
		} else if run.Since, err = r.mach.Now(work); err != nil {
			return err
		}
	}
	// the steps are about to start: the window opens here when no restart opened it
	r.openJournalWindow(work, job, run.Since, restarted)
	return nil
}

// restoreBaseline puts the baseline unit back and verifies it (sha256, then slots and
// context from /props). It reports whether the server was restarted. Any failure to verify
// is fatal.
func (r *Runner) restoreBaseline(work context.Context, force bool) (bool, error) {
	if r.cfg.BaselineUnmanaged {
		return false, nil // baseline.manage is false: the baseline is not this daemon's to put back
	}
	if !force && !r.ms.Dirty && len(r.ms.StoppedCompanions) == 0 {
		return false, nil
	}
	r.ledMachineWork("baseline", "")
	if err := r.stopEngine(work); err != nil {
		return false, err
	}
	kind, _, err := r.remoteKind(work)
	if err != nil {
		return false, err
	}
	restart := r.ms.DirtyRestart || !r.srv.Healthy(work)
	if kind == "variant" {
		if sha, err := r.mach.BackupSHA(work); err != nil {
			return false, err
		} else if sha != r.cfg.BaselineSHA {
			return false, fatal(domain.CodeBackupMismatch) // an unverified backup is never copied over the unit
		}
		r.ms.Dirty, r.ms.DirtyRestart = true, true
		if err := r.saveMS(work); err != nil {
			return false, err
		}
		if err := r.mach.RestoreBackup(work); err != nil {
			return false, err
		}
		restart = true
	}
	if sha, err := r.mach.UnitSHA(work); err != nil {
		return false, err
	} else if sha != r.cfg.BaselineSHA {
		return false, fatal(domain.CodeRestoreSHA)
	}
	if restart {
		r.ms.Dirty, r.ms.DirtyRestart = true, true
		if err := r.saveMS(work); err != nil {
			return false, err
		}
		since, err := r.mach.Now(work)
		if err != nil {
			return false, err
		}
		restartBegan := time.Now()
		if err := r.mach.RestartService(work); err != nil {
			return false, err
		}
		if why, _ := r.waitHealth(work, work, false); why != "" {
			r.rec.ServerRestart(domain.CodeRestoreHealth, 0)
			return false, fatal(domain.CodeRestoreHealth)
		}
		r.rec.ServerRestart("ok", time.Since(restartBegan).Seconds())
		r.ms.Configured, r.ms.Since = r.journal(work, since).Configured, since
		r.ms.ImageID = ""
		if text, err := r.baselineText(work); err == nil {
			r.ms.ImageID = r.storeImageID(work, text)
		}
	}
	// a baseline is never called verified while an engine's container exists
	if err := r.engineContainersLeft(work); err != nil {
		return false, err
	}
	p, err := r.srv.Props(work)
	if err != nil || p.TotalSlots != r.cfg.BaselineSlots || p.NCtx != r.cfg.BaselineNCtx {
		return false, fatal(domain.CodeRestoreProps)
	}
	// the companion units this runner stopped belong to the baseline: start them again
	if err := r.companions(work, r.keepStopped); err != nil {
		var failure *domain.JobFailure
		if errors.As(err, &failure) {
			return false, nil // the job that wants it stopped fails for it, in install
		}
		return false, err
	}
	r.ms.InstalledSHA = r.cfg.BaselineSHA
	r.ms.Dirty, r.ms.DirtyRestart, r.ms.InstalledJob, r.ms.InstalledKey = false, false, "", domain.ServerSpec{Baseline: true}.Key()
	r.ms.ServerStopped = false
	if was := r.ms.State; was != "" {
		_ = r.store.AddStateChange(work, domain.StateChange{Kind: domain.ChangeBaseline, From: was, By: "queue"})
	}
	r.ms.State, r.ms.StateSHA, r.ms.StateSince = "", "", nil
	if err := r.saveMS(work); err != nil {
		return false, err
	}
	r.log.Info("baseline verified", "sha", r.cfg.BaselineSHA[:12], "slots", p.TotalSlots, "n_ctx", p.NCtx, "restarted", restart)
	return restart, nil
}

// storeImageID is the id the machine's store has for the image a unit names, or "".
func (r *Runner) storeImageID(work context.Context, unit string) string {
	sum, err := domain.SummarizeUnit(unit)
	if err != nil {
		return ""
	}
	id, err := r.mach.ImageID(work, sum.Image)
	if err != nil {
		return ""
	}
	return id
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// stopForJob stops the model server for a job that runs without it (a build that needs
// the machine's memory and cores). The unit is put back to the baseline first, so what is
// started again afterwards is the baseline; the units that belong to the model server
// (the companions of the configuration) are stopped with it. Nothing waits for health. The
// machine is marked as not as it should be, so the usual restore starts and verifies the
// server afterwards, also after a crash.
func (r *Runner) stopForJob(work context.Context, job *domain.Job) error {
	if r.cfg.BaselineUnmanaged {
		// baseline.manage is false: the baseline server is left as it is (the operator stops it,
		// or the engine does not need it stopped)
		r.ms.InstalledJob, r.ms.InstalledKey = job.ID, job.ServerKey
		if err := r.saveMS(work); err != nil {
			return err
		}
		if job.Run.Since == "" {
			since, err := r.mach.Now(work)
			if err != nil {
				return err
			}
			job.Run.Since = since
		}
		return nil
	}
	kind, _, err := r.remoteKind(work)
	if err != nil {
		return err
	}
	r.leaveState(work, job.ID)
	r.ms.Dirty, r.ms.DirtyRestart, r.ms.ServerStopped = true, true, true
	r.ms.InstalledJob, r.ms.InstalledKey = job.ID, job.ServerKey
	if err := r.saveMS(work); err != nil {
		return err
	}
	if kind == "variant" {
		if sha, err := r.mach.BackupSHA(work); err != nil {
			return err
		} else if sha != r.cfg.BaselineSHA {
			return fatal(domain.CodeBackupMismatch)
		}
		if err := r.mach.RestoreBackup(work); err != nil {
			return err
		}
	}
	if sha, err := r.mach.UnitSHA(work); err != nil {
		return err
	} else if sha != r.cfg.BaselineSHA {
		return fatal(domain.CodeRestoreSHA)
	}
	if err := r.mach.StopService(work); err != nil {
		return err
	}
	state, err := r.mach.ServiceState(work)
	if err != nil {
		return err
	}
	if state != "inactive" && state != "failed" || r.srv.Healthy(work) {
		r.log.Error("the model server did not stop", "job", job.ID, "state", state)
		return &domain.JobFailure{Code: domain.CodeServerNotStopped}
	}
	if err := r.companions(work, r.policy().Companions); err != nil {
		return err
	}
	r.ms.ImageID = ""
	if err := r.saveMS(work); err != nil {
		return err
	}
	r.log.Info("model server stopped for the job", "job", job.ID)
	run := &job.Run
	run.Restarted, run.ServerStopped, run.Props, run.StoppedCompanions = false, true, nil, append([]string{}, r.ms.StoppedCompanions...)
	if run.Since == "" {
		if run.Since, err = r.mach.Now(work); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) jobDir(id string) string { return filepath.Join(r.cfg.ResultsRoot, id) }

// collectSpans stores the new spans of a step and posts them. seen avoids reading a span
// file twice; the store refuses duplicates across restarts.
func (r *Runner) collectSpans(ctx context.Context, job *domain.Job, rec *domain.StepResult, seen map[string]bool) {
	err := r.spans.ReadSpans(ctx, rec.Out, func(name string) bool { return seen[name] || !domain.ValidSpanName(name) },
		func(name string, raw map[string]any) {
			seen[name] = true
			data := domain.CleanSpan(raw)
			b, err := json.Marshal(data)
			if err != nil {
				return
			}
			isNew, err := r.store.SaveSpan(ctx, domain.Span{JobID: job.ID, Step: rec.Name, Name: name, Data: b})
			if err != nil || !isNew {
				return
			}
			rec.Spans++
			r.rec.SpanFinished(rec.Tool)
			if !job.Spec.Notify.Spans {
				return
			}
			parts := domain.SplitParts(data, 3200)
			if len(parts) == 0 {
				parts = []map[string]any{{}}
			}
			for n, part := range parts {
				part["span"], part["part"] = name, fmt.Sprintf("%d/%d", n+1, len(parts))
				r.notify(ctx, job.Spec.Notify.Topic, "span "+job.ID+"/"+rec.Name, part, 3)
			}
		})
	if err != nil {
		r.log.Warn("read spans", "job", job.ID, "step", rec.Name)
	}
}

// setGuard records the latest guard reading for status displays.
func (r *Runner) setGuard(mem, floor float64) {
	r.mu.Lock()
	r.cur.MemAvailableGiB, r.cur.MinMemAvailableGiB = &mem, floor
	r.mu.Unlock()
}

// runStep runs one step under the guards and returns its outcome.
// jobGrace is the time a job gets when its time budget is used up already. It is what a job
// that is resumed or taken over gets, so that it is never timed out the moment it starts.
const jobGrace = time.Minute

// jobClock is a job's time budget for one run of a step. The budget (guards.job_timeout_min)
// counts only the time the job was running: its server's install and its steps, across
// daemon restarts (RunRecord.RanSeconds). Time paused, yielded or waiting does not count.
type jobClock struct {
	limitMin float64       // guards.job_timeout_min
	budget   time.Duration // the same, as a duration
	ran      time.Duration // running time the job had before this run of the step
	began    time.Time     // when this run of the step began
}

func newJobClock(job *domain.Job, now time.Time) jobClock {
	m := job.Spec.Guards.JobTimeoutMin
	return jobClock{
		limitMin: m,
		budget:   time.Duration(m * float64(time.Minute)),
		ran:      time.Duration(job.Run.RanSeconds * float64(time.Second)),
		began:    now,
	}
}

// deadline is when the job's budget runs out: what is left of it, counted from began. A
// budget that is used up already gets jobGrace.
func (c jobClock) deadline() time.Time {
	left := c.budget - c.ran
	if left <= 0 {
		left = jobGrace
	}
	return c.began.Add(left)
}

// detail is the error text of a job stopped by its time limit: the running time used, and
// the time that does not count (paused, yielded or waiting since the job first started).
func (c jobClock) detail(now time.Time, started *time.Time) string {
	ran := c.ran + now.Sub(c.began)
	var notCounted time.Duration
	if started != nil {
		notCounted = max(now.Sub(*started)-ran, 0)
	}
	return fmt.Sprintf("job time limit %g min reached (%d min running, not counting %d min paused or waiting)",
		c.limitMin, int(ran.Minutes()), int(notCounted.Minutes()))
}

func (r *Runner) runStep(ctx, work context.Context, job *domain.Job, i int, clock jobClock, att domain.StepProcess, sig laneSig) string {
	step := job.Spec.Steps[i]
	rec := &job.Run.Steps[i]
	tool := r.policy().Tools[step.Tool]
	dir := r.jobDir(job.ID)
	r.ledJob(job, domain.UsageStep, i)
	if att == nil {
		r.execs.enter(job, domain.PhaseSetup, i) // the command runs only once it is started
	}
	out := filepath.Join(dir, rec.Name)
	argv := domain.BuildArgv(tool, step, map[string]string{
		domain.InjectOut: out, domain.InjectJobDir: dir, domain.InjectJobID: job.ID,
		domain.InjectServerFlags: job.Run.ServerFlags, domain.InjectBaseURL: r.policy().ServerBaseURL})
	limit := step.TimeoutMin
	if limit == 0 {
		limit = job.Spec.Guards.StepTimeoutMin
	}
	// a step that was interrupted had its cloud task terminated: it must not be adopted
	interrupted := rec.Outcome == domain.OutcomeInterrupted
	if att == nil {
		now := r.now().UTC()
		rec.Out, rec.Log, rec.StartedAt, rec.Outcome, rec.Exit = out, filepath.Join(dir, rec.Name+".log"), &now, domain.OutcomeRunning, nil
		rec.Progress = nil // a step that runs again reports again (ProgressSeen stays)
		rec.StalledSince = nil
		rec.PauseAsked, rec.PauseForced = nil, false
		_ = r.spans.ClearPause(work, out) // a request left by the pause this step is resumed from
		rec.Unit, rec.StatusFile, rec.Attached = "", "", 0
	} else {
		r.restartStallClock(rec)
	}

	// gp is the GPU side of the step (nil without GPU clocks): sampled while the step runs,
	// the baseline put back when it ends, whatever the outcome
	var gp *gpuStep
	finish := func(outcome string) string {
		r.execs.leave(job)
		end := r.now().UTC()
		rec.PID, rec.FinishedAt, rec.Outcome = 0, &end, outcome
		r.gpuEnd(work, job, i, rec, gp)
		r.log.Info("step finished", "job", job.ID, "step", rec.Name, "outcome", outcome, "exit", exitValue(rec.Exit))
		if outcome != domain.OutcomeInterrupted && outcome != domain.OutcomePaused {
			r.rec.StepFinished(rec.Tool, outcome) // a yield counts as outcome "yielded"
		}
		switch outcome {
		case domain.OutcomeGuard:
			r.rec.GuardTrip("memory")
		case domain.OutcomeGuardRead:
			r.rec.GuardTrip("unreadable")
		}
		// a yield posts its own message (see yieldJob)
		if job.Spec.Notify.Spans && outcome != domain.OutcomeInterrupted && outcome != domain.OutcomePaused && outcome != domain.OutcomeYielded {
			prio := 3
			if outcome != domain.OutcomeOK {
				prio = 4
			}
			body := map[string]any{"job": job.ID, "step": rec.Name, "outcome": outcome, "spans": rec.Spans}
			if rec.Exit != nil {
				body["exit"] = *rec.Exit
			}
			if rec.GPU != nil && rec.GPU.Requested != nil {
				body["clocks"] = gpuTag(rec.GPU.Requested)
			}
			if rec.Error != "" {
				body["error"] = rec.Error
			}
			r.notify(work, job.Spec.Notify.Topic, "step finished "+job.ID+"/"+rec.Name, body, prio)
		}
		if outcome != domain.OutcomeInterrupted && outcome != domain.OutcomePaused && outcome != domain.OutcomeYielded {
			r.events.stepFinished(work, job, i)
		}
		return outcome
	}

	proc := att
	if att != nil {
		// taken over from an earlier daemon: nothing is started, nothing is counted as a resume
		rec.Attached++
		sig.setCurrent(job.ID, domain.JobRunning.String(), rec.Name)
		_ = r.store.UpdateJob(work, job)
		r.log.Info("step taken over", "job", job.ID, "step", rec.Name, "pid", rec.PID, "unit", rec.Unit)
		gp, _ = r.gpuBegin(job, i, rec, false)
		r.gpuSampling(work, gp, rec)
	} else {
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			return finish(domain.OutcomeCancelled)
		}
		// The disk guard: a step that declares what it will write does not start when that
		// would leave its volume below the minimum free space.
		if code, detail := r.tier.guard(work, job, step.Disk); code != "" {
			rec.Error, job.Run.ErrorDetail = code, detail
			if code == domain.CodeDiskLow {
				r.rec.DiskLowRefusal()
			}
			r.log.Warn("step refused by the disk guard", "job", job.ID, "step", rec.Name, "code", code, "detail", detail)
			return finish(domain.OutcomeFailed)
		}
		// GPU clocks: set, read back and settled before the step starts, never during the
		// model's load and never while a step of the job runs
		var refuse string
		if gp, refuse = r.gpuBegin(job, i, rec, true); refuse != "" {
			rec.Error = refuse
			return finish(domain.OutcomeFailed)
		}
		if gp != nil && gp.eff != nil {
			code, stop, applied := r.gpuApply(ctx, work, job, i, gp.eff, sig)
			switch {
			case code != "":
				rec.Error = code
				return finish(domain.OutcomeFailed)
			case stop != "":
				return finish(stop)
			}
			rec.GPU.Applied = applied
		}
		cmd := domain.StepCommand{Argv: argv, Dir: tool.Cwd, Env: r.stepEnv(job.ID, tool.Env), LogPath: rec.Log, MaxSeconds: int(limit * 60),
			JobID: job.ID, Step: rec.Name}
		if job.Spec.IsBuild() {
			if err := r.buildCommand(work, job, i, &cmd); errors.Is(err, errBuildProfileGone) {
				rec.Error = domain.CodeBuildProfileGone
				job.Run.ErrorDetail = err.Error()
				return finish(domain.OutcomeFailed)
			} else if err != nil {
				rec.Error = domain.ReasonOf(err) // cloud_pool_not_brokered ends the job with it
				job.Run.ErrorDetail = "build step: " + err.Error()
				r.log.Error("step not started", "job", job.ID, "step", rec.Name, "error", err)
				return finish(domain.OutcomeSpawnFailed)
			}
			rec.Container = cmd.ContainerName
		}
		if err := r.attemptStepNetwork(job.ID, &cmd); err != nil {
			job.Run.ErrorDetail = err.Error()
			r.log.Error("step not started", "job", job.ID, "step", rec.Name, "error", err)
			return finish(domain.OutcomeSpawnFailed)
		}
		var oldTask string
		if cmd.Remote != nil {
			// A cloud step: what finds the task again is stored before it is submitted,
			// and if that store fails nothing is submitted.
			if cr, ok := r.steps.(cloudStepRunner); ok && interrupted && job.Run.Build.CloudTask != "" {
				base, _ := cr.CloudTaskName(cmd.Runtime, job.ID)
				// a retried job's attempt keeps its own name under the resume suffix
				base = domain.CloudAttemptTask(base, len(job.Run.Build.CloudAttempts)+1)
				oldTask = job.Run.Build.CloudTask
				cmd.Remote.TaskName = fmt.Sprintf("%s-r%d", base, job.Run.Resumes+rec.Resumes)
				cmd.Remote.Resubmit = true
				if cmd.StepIndex > 0 {
					// a new task starts from a fresh workspace: it runs the steps before this one again
					r.log.Info("resubmitted cloud task reruns the steps before the resumed one", "job", job.ID,
						"task", cmd.Remote.TaskName, "step", rec.Name, "rerun_steps", cmd.StepIndex)
				}
			}
			job.Run.Build.CloudTask = cmd.Remote.TaskName
			r.setRemote(job, cmd.Runtime, cmd.Remote.TaskName)
			cmd.Name = domain.CloudStepUnit(rootdomain.RuntimeKind(cmd.Runtime).CloudPool(), cmd.Remote.TaskName, cmd.StepIndex)
			cmd.StatusPath = filepath.Join(dir, rec.Name+".status.json")
			rec.Unit, rec.StatusFile = cmd.Name, cmd.StatusPath
			if err := r.store.UpdateJob(work, job); err != nil {
				job.Run.ErrorDetail = "cloud step: store the unit before submitting: " + err.Error()
				r.log.Error("step not started", "job", job.ID, "step", rec.Name, "error", err)
				return finish(domain.OutcomeSpawnFailed)
			}
			if cr, ok := r.steps.(cloudStepRunner); ok && oldTask != "" && oldTask != cmd.Remote.TaskName {
				stopCtx, cancel := context.WithTimeout(work, time.Minute)
				_ = cr.StopCloudTask(stopCtx, cmd.Runtime, oldTask)
				cancel()
				r.cloudCleanup(work, cmd.Runtime, oldTask, job.ID)
			}
		} else if domain.DetachedFor(r.steps, cmd) {
			// what finds the step again is stored before it starts
			cmd.Name = fmt.Sprintf("nexus-step-%s-%d-r%d", job.ID, i+1, job.Run.Resumes+rec.Resumes)
			cmd.StatusPath = filepath.Join(dir, rec.Name+".status.json")
			rec.Unit, rec.StatusFile = cmd.Name, cmd.StatusPath
			_ = r.store.UpdateJob(work, job)
		}
		// Staging and submitting a cloud task can take long: a cancel of the job or a stop
		// of the daemon ends it.
		startCtx, endStart := context.WithCancel(work)
		var cancelled, watched chan struct{}
		if cmd.Remote != nil && (cmd.StepIndex == 0 || cmd.Remote.Resubmit) {
			cancelled, watched = make(chan struct{}), make(chan struct{})
			done := startCtx.Done()
			go func() {
				defer close(watched)
				stop := ctx.Done()
				for {
					select {
					case id := <-sig.cancel:
						if id != job.ID {
							continue
						}
						close(cancelled)
					case <-stop:
					case <-done:
						return
					}
					endStart()
					return
				}
			}()
		}
		kind := r.commandKind(work, job, &cmd)
		var err error
		proc, err = r.steps.Start(startCtx, cmd)
		endStart()
		var why string
		if watched != nil {
			<-watched
			switch {
			case isClosed(cancelled):
				why = domain.OutcomeCancelled
			case err != nil && ctx.Err() != nil:
				why = domain.OutcomeInterrupted
			}
		}
		if (why != "" || err != nil) && (proc != nil || cmd.Remote != nil) {
			r.execs.uncertain(job, i) // the provider may have started the task
		}
		if why != "" {
			if proc != nil {
				proc.Stop(work)
			}
			r.cloudGiveUp(work, job, cmd)
			return finish(why)
		}
		if err != nil {
			r.log.Error("step not started", "job", job.ID, "step", rec.Name, "error", err)
			if cmd.Remote != nil {
				// a cloud step: the typed reason is the job's error code (design section 10)
				job.Run.ErrorDetail = "cloud step not started: " + err.Error()
				if reason := domain.ReasonOf(err); reason != "" {
					rec.Error = reason
				}
				r.cloudGiveUp(work, job, cmd)
			}
			return finish(domain.OutcomeSpawnFailed)
		}
		r.execs.enter(job, kind, i)
		h := proc.Handle()
		rec.PID, rec.Unit = h.PID, h.Unit
		sig.setCurrent(job.ID, domain.JobRunning.String(), rec.Name)
		_ = r.store.UpdateJob(work, job)
		r.log.Info("step started", "job", job.ID, "step", rec.Name, "pid", rec.PID)
		r.gpuSampling(work, gp, rec)
	}

	// The step's own limit counts from its start in this run: a step that was started now
	// counts from its record's start, a step taken over from the takeover on. The job's
	// limit is what its budget has left (see jobClock).
	began := r.now()
	if att == nil && rec.StartedAt != nil {
		began = *rec.StartedAt
	}
	deadline := began.Add(time.Duration(limit * float64(time.Minute)))
	byJob := clock.deadline().Before(deadline)
	if byJob {
		deadline = clock.deadline()
	}
	var timeoutC <-chan time.Time
	if r.cfg.Now == nil {
		timeout := time.NewTimer(max(deadline.Sub(r.now()), 0))
		defer timeout.Stop()
		timeoutC = timeout.C
	}
	onTimeout := func() string {
		if byJob {
			job.Run.ErrorDetail = clock.detail(r.now(), job.StartedAt)
			return domain.OutcomeTimeout
		}
		if tool.Reentrant {
			job.Run.ErrorDetail = fmt.Sprintf("step time limit %g min reached; reentrant step parked — resume to continue", limit)
			return domain.OutcomePaused
		}
		job.Run.ErrorDetail = fmt.Sprintf("step time limit %g min reached", limit)
		return domain.OutcomeTimeout
	}
	ticker := time.NewTicker(r.cfg.GuardPoll)
	defer ticker.Stop()
	seen := map[string]bool{}
	misses := 0
	guard := func() string {
		if domain.IsCloudStepUnit(rec.Unit) {
			return "" // a cloud step claims no local memory: the local floor does not apply
		}
		mem, err := r.mach.MemAvailableGiB(work)
		if err != nil {
			if misses++; misses >= r.cfg.GuardMaxReadFailures {
				return domain.OutcomeGuardRead
			}
			return ""
		}
		misses = 0
		sig.setGuard(mem, job.Spec.Guards.MinMemAvailableGiB)
		if rec.MinMemSeenGiB == nil || mem < *rec.MinMemSeenGiB {
			rec.MinMemSeenGiB = &mem
		}
		if mem < job.Spec.Guards.MinMemAvailableGiB {
			return domain.OutcomeGuard
		}
		return ""
	}
	// A pause of this job: at once, or (graceful) when the tool has finished the unit it
	// is on, which shows as "done" rising in its progress file. A tool that reports no
	// progress is not stopped mid-step: the pause then takes effect when the step ends.
	//
	// A tool that pauses by file (it runs several things at once) is asked instead: the
	// request file appears in its result directory, the tool finishes what is running,
	// starts nothing new and exits with PausedExit. Past the tool's pause_wait the step is
	// stopped by signal after all. A withdrawn pause removes the file again.
	var pause *domain.PauseRequest
	pauseBase := -1
	byFile := tool.Pause == domain.PauseByFile
	wait := time.Duration(tool.PauseWaitSeconds) * time.Second
	if wait <= 0 {
		wait = 30 * time.Minute
	}
	asked := func() bool { return byFile && rec.PauseAsked != nil }
	checkPause := func() string {
		req := r.pauseRequest(work, job)
		if req == nil {
			if pause != nil || asked() {
				pause = nil
				// The queue stops showing the pause before the request file goes: whoever
				// sees the file gone (the tool, a client) then also sees no pause pending.
				sig.setPausing("", nil, 0)
				if asked() {
					rec.PauseAsked = nil
					if err := r.spans.ClearPause(work, out); err != nil {
						r.log.Warn("the pause request file could not be removed", "job", job.ID, "step", rec.Name)
					}
					r.log.Info("pause withdrawn: the request file is removed", "job", job.ID, "step", rec.Name)
				}
			}
			return ""
		}
		if pause == nil {
			pauseBase = -1
			r.log.Info("pause requested", "job", job.ID, "step", rec.Name, "mode", req.Mode, "server", req.Server)
		}
		pause = req // the latest request counts: "now" may follow a graceful one that still waits
		if pause.Mode == domain.PauseNow {
			return domain.OutcomePaused
		}
		if byFile {
			if rec.PauseAsked == nil {
				now := r.now().UTC()
				if err := r.spans.RequestPause(work, out, now, "pause-job"); err != nil {
					r.log.Warn("the pause request file could not be written; pausing by signal", "job", job.ID, "step", rec.Name)
					rec.PauseForced = true
					return domain.OutcomePaused
				}
				rec.PauseAsked = &now
				r.log.Info("pause request file written; waiting for the tool to finish what is running", "job", job.ID, "step", rec.Name, "limit_s", int(wait.Seconds()))
			}
			sig.setPausing("tasks", rec.PauseAsked, int(wait.Seconds()))
			if waited := r.now().Sub(*rec.PauseAsked); waited >= wait {
				rec.PauseForced = true
				r.log.Warn("the tool did not exit within its pause_wait: stopping the step by signal", "job", job.ID, "step", rec.Name, "waited_s", int(waited.Seconds()))
				return domain.OutcomePaused
			}
			return ""
		}
		if tool.Reentrant {
			return domain.OutcomePaused
		}
		switch p := rec.Progress; {
		case p == nil:
			sig.setPausing("step", nil, 0)
		case pauseBase < 0:
			pauseBase = p.Done
			sig.setPausing("unit", nil, 0)
		case p.Done > pauseBase && p.Done < p.Total:
			return domain.OutcomePaused
		}
		return ""
	}
	why := guard()
	if why == "" {
		why = checkPause()
	}
	if why == "" && !r.now().Before(deadline) {
		why = onTimeout()
	}
	if why == "" && att != nil {
		// a cancel stored while no daemon watched (or before this run took the signal)
		// still stops a step taken over
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			why = domain.OutcomeCancelled
		}
	}
	for why == "" {
		select {
		case <-proc.Done():
			r.execs.leave(job)
			r.collectSpans(work, job, rec, seen)
			r.readProgress(rec)
			// a step that ends between two polls may have moved since the last one: a stall
			// that moved is cleared (and announced) here too; no stop is decided at the end
			_ = r.stallCheck(work, job, rec, 0)
			code := proc.ExitCode()
			rec.Exit = &code
			detail := stepDetail(proc)
			if reason := stepReason(proc); code != 0 && domain.IsCloudCode(reason) {
				rec.Error = reason
				job.Run.ErrorDetail = "cloud step ended: " + reason
				if detail != "" {
					job.Run.ErrorDetail += ": " + detail
				}
				return finish(domain.OutcomeFailed)
			}
			if code != 0 && job.Spec.IsBuild() && oomKilled(proc) {
				rec.Error = domain.CodeClaimExceeded
				job.Run.ErrorDetail = fmt.Sprintf("a step used more memory than the %d GiB the build claims and was killed", job.Spec.Build.MemoryGiB)
				return finish(domain.OutcomeFailed)
			}
			if code == 0 {
				if !r.passGate(work, job, i) {
					return finish(domain.OutcomeFailed)
				}
				return finish(domain.OutcomeOK)
			}
			// a tool that was asked to pause by file says "paused cleanly" with this status
			if code == domain.PausedExit && asked() && r.pauseRequest(work, job) != nil {
				return finish(domain.OutcomePaused)
			}
			// A status in the tool's yield_exits, with no pause asked for (the same status 75
			// is also "paused cleanly" above): a temporary failure. The step is parked, not
			// failed, and runs again with the same --out when the job is resumed. Past
			// limits.max_tool_yields yields of one job it fails with yield_limit.
			//
			// A status in the yield_exits of a resource the tool requires says the resource
			// went away: the job is parked as above and the queue wakes the resource and puts
			// the job back in line by itself. A status that is in the tool's own yield_exits
			// only waits for a person. A status in both is the resource's.
			if r.policy().YieldsOn(step.Tool, code) && pause == nil && rec.PauseAsked == nil && r.pauseRequest(work, job) == nil {
				if job.Run.Yields >= r.maxToolYields() {
					rec.Error = domain.CodeYieldLimit
					return finish(domain.OutcomeFailed)
				}
				job.Run.Yields++
				rec.YieldReason, rec.YieldExit = domain.YieldToolExit, code
				rec.YieldResource = r.policy().YieldResource(step.Tool, code)
				return finish(domain.OutcomeYielded)
			}
			if detail != "" {
				job.Run.ErrorDetail = fmt.Sprintf("step %s exited %d: %s", rec.Name, code, detail)
			}
			return finish(domain.OutcomeFailed)
		case <-ctx.Done():
			if r.leaveStep(rec) {
				// the daemon stops (a new version, say); the step runs on and the next
				// daemon takes it over
				r.collectSpans(work, job, rec, seen)
				r.readProgress(rec)
				r.left.Store(true)
				r.execs.letGo(job) // its phase stays open: the next daemon goes on with it
				r.gpuLeave(gp)     // the clocks stay: the next daemon takes the step over and restores them
				r.log.Info("step left running", "job", job.ID, "step", rec.Name, "pid", rec.PID, "unit", rec.Unit)
				return outcomeLeft
			}
			why = domain.OutcomeInterrupted
		case id := <-sig.cancel:
			if id == job.ID {
				why = domain.OutcomeCancelled
			}
		case <-timeoutC:
			why = onTimeout()
		case <-sig.pause:
			r.readProgress(rec)
			why = checkPause()
		case <-ticker.C:
			why = guard()
			r.collectSpans(work, job, rec, seen)
			r.readProgress(rec)
			if why == "" {
				why = r.stallCheck(work, job, rec, step.StallFailMin)
			}
			_ = r.store.UpdateJob(work, job)
			if why == "" {
				why = checkPause()
			}
			if why == "" && !r.now().Before(deadline) {
				why = onTimeout()
			}
		}
	}
	proc.Stop(work)
	r.collectSpans(work, job, rec, seen)
	r.readProgress(rec)
	return finish(why)
}

// stallCheck watches a running step's progress (limits.stall_minutes). A step whose
// progress has not moved for that long is flagged stalled, and one message says so; when
// progress moves again the flag is cleared, with one message. A flagged step that has been
// stalled for failMin minutes (its stall_fail_min) is stopped: the result is OutcomeStalled.
// Only a step whose tool reports progress is checked.
func (r *Runner) stallCheck(work context.Context, job *domain.Job, rec *domain.StepResult, failMin float64) string {
	limit := r.policy().StallLimit(rec.Tool)
	p := rec.Progress
	if limit <= 0 || p == nil {
		return ""
	}
	now, topic := r.now(), job.Spec.Notify.Topic
	// A zero time is no time: a record without a change time counts from now, and a zero
	// stall start is dropped (no minutes are ever computed from the zero time.Time).
	if p.Moved.IsZero() {
		p.Moved = now
	}
	if rec.StalledSince != nil && rec.StalledSince.IsZero() {
		rec.StalledSince = nil
	}
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"job": job.ID, "step": rec.Name, "done": p.Done, "total": p.Total, "lane": job.Spec.LaneName()}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	if rec.StalledSince != nil && p.Moved.After(*rec.StalledSince) {
		stalled := stalledMinutes(p.Moved.Sub(*rec.StalledSince))
		rec.StalledSince = nil
		r.log.Info("step progress moved again", "job", job.ID, "step", rec.Name)
		r.notify(work, topic, "step resumed progress "+job.ID+"/"+rec.Name, body(map[string]any{"stalled_minutes": stalled}), 3)
		r.changes.bump()
	}
	if rec.StalledSince == nil {
		quiet := now.Sub(p.Moved)
		if quiet < time.Duration(limit*float64(time.Minute)) {
			return ""
		}
		since := p.Moved
		rec.StalledSince = &since
		r.log.Warn("step stalled", "job", job.ID, "step", rec.Name, "done", p.Done, "total", p.Total)
		r.notify(work, topic, "step stalled "+job.ID+"/"+rec.Name, body(map[string]any{"minutes_since_change": stalledMinutes(quiet)}), 4)
		r.changes.bump()
	}
	if failMin > 0 && now.Sub(*rec.StalledSince) >= time.Duration(failMin*float64(time.Minute)) {
		r.log.Warn("step stopped: stalled", "job", job.ID, "step", rec.Name, "stall_fail_min", failMin)
		return domain.OutcomeStalled
	}
	return ""
}

// stalledMinutes is a stall's length in whole minutes for the stalled and resumed messages: the
// nearest minute, and at least 1 for any positive stall (a stall under half a minute is not 0 minutes).
func stalledMinutes(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	m := int(math.Round(d.Minutes()))
	if m < 1 {
		m = 1
	}
	return m
}

// restartStallClock starts a taken-over step's stall clock at the takeover: the step's progress
// counts as moved at that moment, whatever time the daemon that left the step persisted and
// whatever the progress file's modification time says. Neither can move the clock earlier
// (which would flag a step before the limit has passed since the takeover) or later (a future
// Moved would make the quiet time negative and the stall would not fire until the clock caught
// up). A stall flagged before the restart is dropped without a message: it was announced
// already, and a step still stuck is flagged (and announced) once the limit has passed since
// the takeover. Nothing is posted here, so a stale record cannot post "resumed".
func (r *Runner) restartStallClock(rec *domain.StepResult) {
	rec.StalledSince = nil
	if rec.Progress == nil {
		return // the first reading starts the clock
	}
	rec.Progress.Moved = r.now().UTC() // also when the record has no change time (a zero time)
}

// readProgress takes in the step's progress file, when its tool writes one. A missing or
// unusable file leaves the step without determinate progress; a file that turns unusable
// later keeps the last good reading.
func (r *Runner) readProgress(rec *domain.StepResult) {
	raw, _, ok := r.spans.ReadProgress(context.Background(), rec.Out)
	if !ok {
		return
	}
	p, ok := domain.ParseProgress(raw)
	if !ok {
		return
	}
	p = p.Observe(rec.Progress, r.now().UTC())
	rec.Progress, rec.ProgressSeen = &p, true
}

// runJob takes one job from installing to its end state.
func (r *Runner) runJob(ctx, work context.Context, job *domain.Job, resumed bool) error {
	var err error
	if job.Spec.Lease != nil {
		err = r.runLease(ctx, work, job, resumed)
	} else {
		err = r.runJobBody(ctx, work, job, resumed)
	}
	r.execs.settle(job)
	if ctx.Err() == nil { // a stop leaves the lane as it is: the ledger's stop records it
		r.ledAfterJob(work, job)
	}
	return err
}

func (r *Runner) runJobBody(ctx, work context.Context, job *domain.Job, resumed bool) error {
	defer r.setCurrent("", "", "")
	topic := job.Spec.Notify.Topic
	r.resv.jobStarted(work, job)
	if !resumed {
		now := r.now().UTC()
		job.StartedAt, job.Error, job.FinishedAt = &now, "", nil
		job.Run = domain.RunRecord{Results: r.jobDir(job.ID)}
		for i, s := range job.Spec.Steps {
			job.Run.Steps = append(job.Run.Steps, domain.StepResult{Name: domain.StepName(i, s), Tool: s.Tool})
		}
		// The runner holds the job before its state says installing: a pause or another call
		// that sees the state must find the job held (PauseJob asks holdsJob).
		r.setCurrent(job.ID, domain.JobInstalling.String(), "")
		if err := r.fsm.fire(work, job.ID, domain.TriggerStart); err != nil {
			return nil // cancelled between the query and the start: nothing to do
		}
		// A state applied by hand lasts until the next job; after the queue's work the
		// machine returns to the default.
		_ = r.store.DeleteSetting(work, keyStateWanted)
		if err := r.store.UpdateJob(work, job); err != nil {
			return err
		}
	}
	var att *attachment
	if r.att != nil && r.att.job == job.ID {
		att, r.att = r.att, nil
	}
	if att == nil {
		r.setCurrent(job.ID, domain.JobInstalling.String(), "")
		r.ledJob(job, domain.UsageInstall, -1)
		r.execs.begin(job, r.admitted(job))
		r.log.Info("job started", "job", job.ID, "owner", job.Owner, "priority", job.Priority, "resumed", resumed)
	} else {
		r.ledJob(job, domain.UsageStep, att.step)
		r.execs.reattach(job, r.admitted(job), att.step, !att.finished, exitedAt(att.proc))
		r.led.TakenOver(work, r.led.mainLane(), job.ID, !att.finished)
	}

	todo := false
	for _, rec := range job.Run.Steps {
		todo = todo || !rec.Final()
	}
	final, code, forceRestore := domain.JobState(-1), "", false
	// The resources the next step needs are checked, and woken when they are not ready, from
	// the job's start: the wait runs while the server is installed (see resources.go).
	var waits *jobWaits
	if todo && att == nil {
		if waits = r.newJobWaits(ctx, work, job, "start"); waits != nil {
			waits.begin()
		}
	}
	defer waits.abort()
	if todo && att == nil {
		// The models the job's engine needs are on the fast disk before its server is touched.
		// This time is not the job's running time.
		r.execs.enter(job, domain.PhaseFetch, -1)
		if err := asFailure(job, r.tier.stage(work, job)); err != nil {
			r.log.Warn("the job's models are not ready", "job", job.ID, "error", errText(err), "detail", job.Run.ErrorDetail)
			var failure *domain.JobFailure
			switch {
			case ctx.Err() != nil && errors.Is(err, ctx.Err()):
				return r.store.UpdateJob(work, job)
			case errors.As(err, &failure) && failure.Code == domain.CodeCancelled:
				for i := range job.Run.Steps {
					if rec := &job.Run.Steps[i]; !rec.Final() {
						rec.Outcome = domain.OutcomeSkipped
					}
				}
				return r.finish(work, job, domain.JobCancelled, domain.CodeCancelled, false)
			case errors.As(err, &failure):
				for i := range job.Run.Steps {
					if rec := &job.Run.Steps[i]; !rec.Final() {
						rec.Outcome = domain.OutcomeSkipped
					}
				}
				return r.finish(work, job, domain.JobFailed, failure.Code, false)
			default:
				if !resumed {
					job.Run, job.StartedAt = domain.RunRecord{}, nil
					_ = r.store.UpdateJob(work, job)
					_ = r.fsm.fire(work, job.ID, domain.TriggerRequeue)
				}
				r.log.Error("test machine error", "job", job.ID, "cause", errText(err))
				return fatal(domain.CodeRemoteError)
			}
		}
		began := r.now()
		r.execs.enter(job, domain.PhaseInstall, -1)
		err := r.install(ctx, work, job)
		r.execs.leave(job)
		elapsed := r.now().Sub(began).Seconds()
		job.Run.RanSeconds += elapsed // installing the server is running time
		if err == nil && job.Run.Restarted {
			job.Run.RestartSeconds = elapsed
		}
		var failure *domain.JobFailure
		switch {
		case err == nil:
		case ctx.Err() != nil && errors.Is(err, ctx.Err()):
			return r.store.UpdateJob(work, job) // stays active; the next start resumes it
		case errors.As(err, &failure) && failure.Code == domain.CodeCancelled:
			// cancelled while its engine was coming up: no step ran
			for i := range job.Run.Steps {
				if rec := &job.Run.Steps[i]; !rec.Final() {
					rec.Outcome = domain.OutcomeSkipped
				}
			}
			final, code, forceRestore = domain.JobCancelled, domain.CodeCancelled, true
		case errors.As(err, &failure):
			final, code, forceRestore = domain.JobFailed, failure.Code, !untouched(failure.Code)
		default:
			// Not this job's fault: give it back to the queue untouched, then halt.
			if !resumed {
				job.Run, job.StartedAt = domain.RunRecord{}, nil
				_ = r.store.UpdateJob(work, job)
				_ = r.fsm.fire(work, job.ID, domain.TriggerRequeue)
			}
			var f *domain.FatalError
			if errors.As(err, &f) {
				return err
			}
			r.log.Error("test machine error", "job", job.ID, "cause", errText(err))
			return fatal(domain.CodeRemoteError)
		}
	}
	if final < 0 {
		if todo && att == nil {
			if err := r.fsm.fire(work, job.ID, domain.TriggerInstalled); err != nil {
				return err
			}
			_ = r.store.UpdateJob(work, job)
			server := "baseline"
			switch {
			case job.Run.Engine != "":
				server = job.Run.Engine // the tag is in "engine_image"
			case job.Spec.Server.Stopped:
				server = "stopped"
			case r.cfg.BaselineUnmanaged:
				server = "unmanaged"
			case job.Run.ServerSHA != r.cfg.BaselineSHA:
				server = short(job.Run.ServerSHA)
			}
			body := map[string]any{"job": job.ID, "owner": job.Owner, "priority": job.Priority, "steps": len(job.Spec.Steps),
				"server": server, "restarted": job.Run.Restarted, "resumed": resumed}
			if job.Run.EngineImage != "" {
				body["engine_image"] = job.Run.EngineImage
			}
			if p := job.Run.Props; p != nil {
				body["props"] = map[string]any{"total_slots": p.TotalSlots, "n_ctx": p.NCtx, "build_info": p.BuildInfo}
			}
			title := "job started "
			if r.unpaused == job.ID {
				title, r.unpaused = "job resumed ", ""
			}
			r.notify(work, topic, title+job.ID, body, 3)
			// A pause asked during the install (see PauseJob) takes effect here, before the
			// first step: the server is installed, and the job stops with no step run.
			if r.pauseRequest(work, job) != nil {
				return r.pauseJob(work, job, -1)
			}
		}
		stopped := ""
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
			// skip_when is evaluated before anything is waited for or started.
			if taken == nil {
				if skip, failed := r.skipGate(work, job, i); skip {
					_ = r.store.UpdateJob(work, job)
					r.events.stepFinished(work, job, i)
					continue
				} else if failed {
					stopped = rec.Error
					_ = r.store.UpdateJob(work, job)
					r.events.stepFinished(work, job, i)
					continue
				}
			}
			// A step that needs a resource waits for it here. The wait is install time, not
			// running time: the clock below starts after it.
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
						return nil // the daemon stops: the job stays running and the next start goes on
					}
				}
			}
			clock := newJobClock(job, r.now())
			outcome := r.runStep(ctx, work, job, i, clock, taken, r.mainSig())
			job.Run.RanSeconds += r.now().Sub(clock.began).Seconds()
			_ = r.store.UpdateJob(work, job)
			if r.gpuTakeHalt() {
				// the GPU clocks could not be put back: the job ends here and the runner halts
				for k := range job.Run.Steps {
					if rk := &job.Run.Steps[k]; !rk.Final() && !rk.Parked() {
						rk.Outcome = domain.OutcomeSkipped
					}
				}
				_ = r.finish(work, job, domain.JobFailed, domain.CodeGPURestore, true)
				return fatal(domain.CodeGPURestore)
			}
			switch outcome {
			case outcomeLeft:
				return nil // the step runs on; the next daemon takes it over
			case domain.OutcomeInterrupted:
				return nil // stays running; the next start resumes it
			case domain.OutcomePaused:
				return r.pauseJob(work, job, i)
			case domain.OutcomeYielded:
				return r.yieldJob(work, job, i)
			case domain.OutcomeGuard, domain.OutcomeGuardRead, domain.OutcomeTimeout, domain.OutcomeStalled, domain.OutcomeCancelled:
				stopped = outcome
			}
			if domain.IsCloudCode(rec.Error) {
				stopped = rec.Error // a cloud failure: the task is gone, the later steps do not run
			}
			if rec.Error == domain.CodeYieldLimit {
				stopped = domain.CodeYieldLimit // too many yields: the job ends here, the later steps do not run
			}
			if rec.Error == domain.CodeDiskLow || rec.Error == CodeDiskUnreadable || rec.Error == domain.CodeDiskUnavailable {
				stopped = rec.Error // the disk guard refused the step: the later steps do not run
			}
			// A graceful pause that waited for the step to end takes effect here, between
			// two steps. After the last step there is nothing left to pause.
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
			r.setCurrent(job.ID, domain.JobCollecting.String(), "")
			r.ledJob(job, domain.UsageCollect, -1)
			r.execs.enter(job, domain.PhaseCollect, -1)
			j := r.journal(work, job.Run.Since)
			job.Run.Journal = &j
			r.rec.LogEvents(j.Counts)
		}
		allOK := true
		for _, rec := range job.Run.Steps {
			allOK = allOK && (rec.Outcome == domain.OutcomeOK || (rec.Outcome == domain.OutcomeSkipped && rec.SkipResult == domain.GateTrue))
		}
		switch {
		case stopped == domain.OutcomeCancelled:
			final, code = domain.JobCancelled, domain.CodeCancelled
		case stopped != "":
			final, code = domain.JobFailed, stopped
		case !allOK:
			final, code = domain.JobFailed, domain.CodeStepFailed
		default:
			final = domain.JobDone
		}
		forceRestore = stopped != ""
	}
	r.captureServerJournal(work, job)
	return r.finish(work, job, final, code, forceRestore)
}

// finish records a job's end: notification, the restore when one is due, then the end state.
func (r *Runner) finish(work context.Context, job *domain.Job, final domain.JobState, code string, forceRestore bool) error {
	r.execs.leave(job)
	final, code = r.workerVerdict(work, job, final, code)
	final, code = r.holdVerdict(work, job, final, code)
	now := time.Now().UTC()
	if r.pauseRequest(work, job) != nil {
		_ = r.store.DeleteSetting(work, pauseKey(job)) // the job ended before the pause took effect
	}
	job.Run.Pause = nil
	job.Run.Staging = nil
	job.Run.WaitingFor, job.Run.WaitingSince = "", nil
	domain.SyncWaiting(job)
	r.tier.stamp(work, job) // its models were used until now
	job.FinishedAt, job.Error, job.Run.Final = &now, code, final.String()
	if err := r.store.UpdateJob(work, job); err != nil {
		return err
	}
	r.releaseJobClaim(job) // its memory is free in the node's hardware ledger
	r.log.Info("job finished", "job", job.ID, "state", final.String(), "error", code)
	r.rec.JobFinished(final.String())
	exits, outcomes := map[string]any{}, map[string]any{}
	for _, rec := range job.Run.Steps {
		outcomes[rec.Name] = rec.Outcome
		if rec.Exit != nil {
			exits[rec.Name] = *rec.Exit
		}
	}
	body := map[string]any{"job": job.ID, "state": final.String(), "results": job.Run.Results, "exits": exits, "outcomes": outcomes}
	if code != "" {
		body["error"] = code
	}
	if job.Run.ErrorDetail != "" {
		body["error_detail"] = job.Run.ErrorDetail
	}
	if b := job.Run.Build; b != nil {
		body["build"] = map[string]any{"commit": b.Commit, "artifacts": len(b.Artifacts), "artifact_bytes": b.ArtifactBytes}
	}
	if j := job.Run.Journal; j != nil {
		counts := map[string]any{}
		for k, v := range j.Counts {
			counts[k] = v
		}
		body["journal"] = map[string]any{"counts": counts, "byte_capacity": j.ByteCapacity}
	}
	prio := 3
	if final != domain.JobDone {
		prio = 4
	}
	r.notify(work, job.Spec.Notify.Topic, "job "+final.String()+" "+job.ID, laneBody(body, job), prio)

	var restoreErr error
	if job.Spec.Server.Engine != "" {
		// taking the job's engine down is server work of this job, not the next job's install
		r.ledJob(job, domain.UsageRestore, -1)
		r.execs.enter(job, domain.PhaseRestore, -1)
	}
	settled := r.releaseLeaseEarly(work, job) // before the engine's slow stop: the lease ends and is recorded meanwhile
	holdsSettled := r.releaseHoldsEarly(work, job)
	restoreErr = r.finishEngine(work, job)
	settled() // the lease's end was recorded while the engine stopped; a peripheral that did not answer is retried by the poll
	holdsSettled()
	if r.wk != nil && job.Spec.Server.Worker != nil {
		_ = r.store.UpdateJob(work, job)
	}
	if restoreErr == nil && forceRestore {
		if err := r.fsm.fire(work, job.ID, domain.TriggerRestore); err == nil {
			r.setCurrent(job.ID, domain.JobRestoring.String(), "")
		}
		r.ledJob(job, domain.UsageRestore, -1)
		r.execs.enter(job, domain.PhaseRestore, -1)
		_, restoreErr = r.restoreIdle(work, true)
	}
	r.execs.end(job, domain.ExecutionStateOf(final)) // before job.finished tells anyone to read it
	if err := r.fsm.fire(work, job.ID, domain.TriggerFor(final)); err != nil {
		return err
	}
	r.ledAfterJob(work, job)
	return restoreErr
}

// pauseRequest returns the pause asked for the given job, if any.
func (r *Runner) pauseRequest(work context.Context, job *domain.Job) *domain.PauseRequest {
	raw, ok, err := r.store.GetSetting(work, pauseKey(job))
	if err != nil || !ok {
		return nil
	}
	var req jobPause
	if json.Unmarshal([]byte(raw), &req) != nil || req.Job != job.ID {
		return nil
	}
	return &req.PauseRequest
}

func (r *Runner) setPausing(what string) { r.setPausingSince(what, nil, 0) }

// setPausingSince also says since when the running tasks were asked to finish, and the
// limit of that wait.
func (r *Runner) setPausingSince(what string, since *time.Time, limit int) {
	r.mu.Lock()
	changed := r.cur.Pausing != what
	r.cur.Pausing, r.cur.PausingSince, r.cur.PausingLimitSeconds = what, since, limit
	r.mu.Unlock()
	if changed {
		r.changes.bump()
	}
}

// pauseJob parks the running job: state paused, results kept. step is the index of the
// step that was stopped and runs again on resume, or -1 for a pause between two steps.
// With "yield" the baseline is restored and other jobs run; with "hold" the variant stays.
func (r *Runner) pauseJob(work context.Context, job *domain.Job, step int) error {
	info := domain.PauseInfo{Mode: domain.PauseGraceful, Server: domain.ServerHold, At: time.Now().UTC()}
	if req := r.pauseRequest(work, job); req != nil {
		info.Mode, info.Server = req.Mode, req.Server
	}
	// A background job holds and yields no server, so its message says nothing of one;
	// the lane says it is the background slot that is freed.
	body := map[string]any{"job": job.ID, "mode": info.Mode}
	if job.Spec.LaneName() == domain.LaneMain {
		body["server"] = info.Server
	}
	if step >= 0 {
		rec := &job.Run.Steps[step]
		info.Step = rec.Name
		body["step"], body["spans"] = rec.Name, rec.Spans
		if p := rec.Progress; p != nil {
			body["done"], body["total"] = p.Done, p.Total
		}
	}
	job.Run.Pause = &info
	if err := r.store.UpdateJob(work, job); err != nil {
		return err
	}
	r.execs.suspend(job)
	if err := r.fsm.fire(work, job.ID, domain.TriggerPause); err != nil {
		return err
	}
	_ = r.store.DeleteSetting(work, pauseKey(job))
	r.log.Info("job paused", "job", job.ID, "step", info.Step, "mode", info.Mode, "server", info.Server)
	if job.Spec.LaneName() == domain.LaneMain {
		if info.Server == domain.ServerYield {
			r.ledIdleMain(work, true)
		} else {
			r.ledJob(job, domain.UsagePausedHold, -1)
		}
	}
	r.notify(work, job.Spec.Notify.Topic, "job paused "+job.ID, laneBody(body, job), 3)
	// A background job never holds or yields the server: there is nothing to restore.
	if info.Server == domain.ServerYield && job.Spec.LaneName() == domain.LaneMain {
		return r.landYield(work, job)
	}
	return nil
}

// maxToolYields is limits.max_tool_yields (3 when the service was built without it).
func (r *Runner) maxToolYields() int {
	if r.cfg.MaxToolYields > 0 {
		return r.cfg.MaxToolYields
	}
	return 3
}

// yieldJob parks a job whose step yielded (its tool exited with a status of its
// yield_exits): the job is paused with the server given up, as by pause-job --yield, and
// its priority and position are kept. A main job restores the baseline (and, through the
// step's end, the GPU clocks) so that other jobs run; a background job frees its slot.
// resume-job puts it back in line; the step then runs again with the same --out.
func (r *Runner) yieldJob(work context.Context, job *domain.Job, step int) error {
	rec := &job.Run.Steps[step]
	lane := job.Spec.LaneName()
	info := domain.PauseInfo{Mode: domain.PauseToolExit, Server: domain.ServerYield, At: time.Now().UTC(), Step: rec.Name,
		YieldReason: rec.YieldReason, YieldExit: rec.YieldExit}
	// the resource went away: the queue wakes it and puts the job back in line itself
	if rec.YieldResource != "" && r.res != nil && r.res.entries[rec.YieldResource] != nil {
		since := info.At
		info.WaitingFor, info.WaitingSince = rec.YieldResource, &since
		job.Run.WaitingFor, job.Run.WaitingSince = rec.YieldResource, &since
		domain.SyncWaiting(job)
		r.res.gone(rec.YieldResource)
	}
	job.Run.Pause = &info
	if err := r.store.UpdateJob(work, job); err != nil {
		return err
	}
	r.execs.suspend(job)
	if err := r.fsm.fire(work, job.ID, domain.TriggerPause); err != nil {
		return err
	}
	_ = r.store.DeleteSetting(work, pauseKey(job))
	r.log.Info("job yielded", "job", job.ID, "step", rec.Name, "exit", rec.YieldExit, "yields", job.Run.Yields, "lane", lane, "resource", info.WaitingFor)
	body := map[string]any{"job": job.ID, "step": rec.Name, "exit": rec.YieldExit, "yields": job.Run.Yields, "lane": lane}
	if info.WaitingFor != "" {
		body["waiting_for"] = info.WaitingFor
	}
	r.notify(work, job.Spec.Notify.Topic, "step yielded "+job.ID+"/"+rec.Name, body, 4)
	if lane == domain.LaneMain {
		r.ledIdleMain(work, true)
		return r.landYield(work, job)
	}
	return nil
}

// landYield is what follows when a main job has given its server up: its engine is stopped (the
// lease goes first), the baseline or the idle state is restored and the lease is settled.
func (r *Runner) landYield(work context.Context, job *domain.Job) error {
	stopErr := r.releaseServer(work, job)
	var err error
	if stopErr == nil {
		_, err = r.restoreIdle(work, false)
	}
	if stopErr != nil {
		return stopErr
	}
	return err
}

// releaseHeld gives up the server of a paused main-lane job that holds it and was asked to
// release it (pause-job --yield on the paused job). The job stays paused and becomes a job
// that yielded: the same as when a pause that yields lands (see pauseJob), so the baseline (or
// the idle state) is restored, the engine is stopped, the ledger records the lane idle and
// the job waits for resume-job and its turn.
func (r *Runner) releaseHeld(work context.Context) error {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 50})
	if err != nil {
		return err
	}
	for _, job := range jobs {
		key := keyJobRelease + job.ID
		if _, ok, _ := r.store.GetSetting(work, key); !ok {
			continue
		}
		_ = r.store.DeleteSetting(work, key)
		if _, want, _ := r.store.GetSetting(work, keyJobResume+job.ID); want || job.CancelRequested {
			continue // it runs next, or goes away with the cancel
		}
		if job.Run.Pause != nil && job.Run.Pause.Server == domain.ServerYield {
			continue
		}
		if job.Run.Pause == nil {
			job.Run.Pause = &domain.PauseInfo{Mode: domain.PauseGraceful, At: time.Now().UTC()}
		}
		job.Run.Pause.Server = domain.ServerYield
		if err := r.store.UpdateJob(work, job); err != nil {
			return err
		}
		r.log.Info("job released its server", "job", job.ID)
		r.notify(work, job.Spec.Notify.Topic, "job released its server "+job.ID, map[string]any{"job": job.ID, "step": job.Run.Pause.Step, "server": domain.ServerYield}, 3)
		r.heldBy = nil
		r.ledIdleMain(work, true)
		if err := r.landYield(work, job); err != nil {
			return err
		}
		r.changes.bump()
	}
	return nil
}

// pausedJobs looks at the paused jobs. A cancelled one is finished (and the baseline
// restored if it held the server). It returns the first job asked to resume, when
// mayResume, and whether a job that is not about to resume holds the server.
//
// A job asked to resume: one that holds the server is returned as resume and runs next;
// one that yielded it is returned in yielded and takes its place in the order.
func (r *Runner) pausedJobs(work context.Context, mayResume bool, rv *domain.Reservation) (resume *domain.Job, held bool, yielded []*domain.Job, err error) {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 50})
	if err != nil {
		return nil, false, nil, err
	}
	r.heldBy = nil
	for _, job := range jobs {
		holds := job.Run.Pause == nil || job.Run.Pause.Server != domain.ServerYield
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
			r.log.Info("paused job cancelled", "job", job.ID)
			if err := r.finish(work, job, domain.JobCancelled, domain.CodeCancelled, holds); err != nil {
				return nil, false, nil, err
			}
			continue
		}
		if _, want, _ := r.store.GetSetting(work, keyJobResume+job.ID); want && mayResume && allowsOwner(rv, job.Owner) {
			// The resume may have been asked after the list was read, together with a change
			// to the job (a parked job put back in line records the end of its wait): run the
			// job as it is stored now, or that change is lost when the job is written again.
			cur, err := r.store.GetJob(work, job.ID)
			if err != nil {
				// Skipping it would leave held unset while it may hold the server.
				return nil, false, nil, err
			}
			if cur.State != domain.JobPaused {
				continue
			}
			job = cur
			holds = job.Run.Pause == nil || job.Run.Pause.Server != domain.ServerYield
			if !holds {
				// a job with a worker waits for its new lease: the broker asks for it (worker.go)
				if singleWorker(job) && !(r.wk != nil && r.wk.granted(work, job)) {
					continue
				}
				yielded = append(yielded, job)
				continue
			}
			if resume == nil {
				resume = job
				continue
			}
		}
		if holds && !held {
			r.heldBy = job
		}
		held = held || holds
	}
	return resume, held, yielded, nil
}

// firstOf returns the job that runs first among jobs, or nil.
func firstOf(jobs []*domain.Job, key string) *domain.Job {
	var best *domain.Job
	for _, j := range jobs {
		if best == nil || domain.RunsBefore(j, best, key) {
			best = j
		}
	}
	return best
}

// unpause takes a paused job back: the step that was stopped runs again with the same
// output directory, and the step's record counts it.
func (r *Runner) unpause(work context.Context, job *domain.Job) error {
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
	r.unpaused = job.ID
	r.log.Info("job resumed", "job", job.ID)
	return nil
}

// reattach looks for a step an earlier daemon left running (or that ended while no daemon
// watched). When there is one it returns its job, ready for runJob to take the step over:
// no resume is counted and nothing is restarted or reinstalled.
func (r *Runner) reattach(work context.Context) *domain.Job {
	active, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobRunning}, Lane: domain.LaneMain, Limit: 10})
	if err != nil {
		return nil
	}
	for _, job := range active {
		if job.Run.Final != "" {
			continue
		}
		for i := range job.Run.Steps {
			rec := &job.Run.Steps[i]
			if rec.Outcome != domain.OutcomeRunning || rec.StatusFile == "" {
				continue
			}
			proc, state := r.steps.Attach(work, domain.StepHandle{Unit: attachUnit(rec.Unit), PID: rec.PID, Status: rec.StatusFile})
			switch state {
			case domain.StepRunning:
				r.log.Info("a running step was found; taking it over", "job", job.ID, "step", rec.Name, "pid", rec.PID)
			case domain.StepFinished:
				r.log.Info("a step ended while no daemon watched; reading its result", "job", job.ID, "step", rec.Name)
			default:
				r.log.Info("a step is gone without a result; it will be run again", "job", job.ID, "step", rec.Name)
				return nil
			}
			r.att = &attachment{job: job.ID, step: i, proc: proc, finished: state == domain.StepFinished}
			return job
		}
	}
	return nil
}

// recover looks at a job a previous runner left unfinished. It returns the job when it can
// go on, and finishes it otherwise.
func (r *Runner) recover(work context.Context) (*domain.Job, error) {
	active, _, err := r.store.ListJobs(work, domain.JobFilter{
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}, Lane: domain.LaneMain, Limit: 10})
	if err != nil {
		return nil, err
	}
	for _, job := range active {
		cur, killed := -1, false
		for i := range job.Run.Steps {
			rec := &job.Run.Steps[i]
			if rec.PID != 0 && rec.Out != "" {
				if r.steps.KillOrphan(work, rec.PID, rec.Out) {
					killed = true
					r.log.Info("killed a left-over step process", "job", job.ID, "pid", rec.PID)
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
			// the end state was already decided; only the restore or the last write was missing
			final, _ = domain.ParseJobState(job.Run.Final)
			code = job.Error
		case job.CancelRequested:
			final, code = domain.JobCancelled, domain.CodeCancelled
		case r.rebooted && !isReentrant:
			final, code = domain.JobFailed, domain.CodeInterruptedByReboot
		case cur < 0 && len(job.Run.Steps) > 0:
			// every step finished; runJob decides the end state without a reinstall
		case job.Run.Resumes >= r.cfg.MaxResumes && !isReentrant:
			final, code = domain.JobFailed, domain.CodeTooManyResumes
		case cur >= 0 && (job.Run.Steps[cur].Outcome == domain.OutcomeRunning || job.Run.Steps[cur].Outcome == domain.OutcomeInterrupted) &&
			!r.policy().Tools[job.Spec.Steps[cur].Tool].Resumable && !isReentrant:
			final, code = domain.JobFailed, domain.CodeNotResumable
		}
		r.recoverExecution(work, job, cur, killed, final < 0)
		if final < 0 {
			job.Run.Resumes++
			if err := r.store.UpdateJob(work, job); err != nil {
				return nil, err
			}
			if job.State != domain.JobInstalling {
				if err := r.fsm.fire(work, job.ID, domain.TriggerResume); err != nil {
					// restoring cannot resume: treat as a crash during the restore
					final, code = domain.JobFailed, domain.CodeNotResumable
				}
			}
			if final < 0 {
				return job, nil
			}
		}
		r.log.Info("job finished on recovery", "job", job.ID, "state", final.String(), "error", code)
		// The restore itself is done by the idle path (the machine state is still dirty).
		if err := r.finish(work, job, final, code, false); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// exitValue is a step's exit status for a log line: the number, or "none" for a step that did not
// exit (a pointer would print as an address).
func exitValue(exit *int) any {
	if exit == nil {
		return "none"
	}
	return *exit
}

// removeStepContainer removes the Podman container a step that did not finish left behind
// (a daemon restart in the middle of a build step), best effort.
func (r *Runner) removeStepContainer(ctx context.Context, job *domain.Job, rec *domain.StepResult) {
	if rec.Container == "" || rec.Final() {
		return
	}
	if cr, ok := r.steps.(domain.ContainerRemover); ok {
		cr.RemoveContainer(ctx, rec.Container)
		r.log.Info("removed a left-over step container", "job", job.ID, "container", rec.Container)
	}
}

// attemptStepNetwork puts a step of a job attempt bridged to devices other
// nodes own into the attempt's own network namespace, where only it reaches
// those bridges. A step that cannot join it (no container step runner, a
// cloud step) fails closed rather than run where the bridges are unreachable
// or, worse, shared.
func (r *Runner) attemptStepNetwork(jobID string, cmd *domain.StepCommand) error {
	if err := r.attempts.failure(jobID); err != nil {
		return err
	}
	if r.attemptNetNS == nil {
		return nil
	}
	ns := r.attemptNetNS(jobID)
	if ns == "" {
		return nil
	}
	// A step that asked for no network keeps none: replacing it with the
	// attempt's namespace would hand it network it never asked for.
	if cmd.Network == rootdomain.NetworkNone {
		return errors.New("remote devices: a step with network none cannot reach the job attempt's bridges to devices other nodes own")
	}
	csr, ok := r.steps.(containerStepRunner)
	if !ok || !csr.RunsStepInContainer() || cmd.Remote != nil {
		return errors.New("remote devices: this step cannot join the job attempt's isolated network namespace")
	}
	cmd.Network = rootdomain.NetworkNetNS
	cmd.NetNSPath = ns
	return nil
}

// stepEnv is a step's env: the tool's, plus the endpoints of the job's remote device leases.
func (r *Runner) stepEnv(jobID string, toolEnv map[string]string) map[string]string {
	if r.remoteDevices == nil {
		return toolEnv
	}
	extra := r.remoteDevices.EnvForJob(jobID)
	if len(extra) == 0 {
		return toolEnv
	}
	env := make(map[string]string, len(toolEnv)+len(extra))
	for k, v := range toolEnv {
		env[k] = v
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}
