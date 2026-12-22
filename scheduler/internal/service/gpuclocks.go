package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// GPU clocks (gpu_clocks in a job or a step). The runner reaches the device only through the
// domain's GPUClocker port, and only for a main-lane step that has a setting; it names no
// vendor, driver or file. The sequence of a step: record the baseline (once, at start, while
// nothing of ours is applied); mark "applied" (persisted); apply the setting; wait out the settle time; poll the read-back (every 500 ms) until the
// device shows what was asked or the verify time is up; run the
// step while sampling at 1 Hz; put the baseline back and read it back; clear the mark. A
// restore that cannot be verified halts the runner (gpu_clocks_restore).

// Setting keys.
const (
	// keyGPUBaseline is the performance level and clocks as they were before nexus
	// changed them (a domain.GPUClockState). keyGPUApplied marks that nexus has a setting
	// applied: the job and step it was applied for (a gpuMark).
	keyGPUBaseline = "gpu_baseline"
	keyGPUApplied  = "gpu_applied"
)

// Defaults of the GPU timings (Config.GPUSample and Config.GPUPoll).
const (
	defaultGPUSample = time.Second
	defaultGPUPoll   = 500 * time.Millisecond
	// defaultGPUVerify is how long a read-back polls for the device to show what was asked
	// (gpu_clocks.verify_seconds), for an apply and for a restore alike.
	defaultGPUVerify = 10 * time.Second
	// gpuIdleCache is how long a reading made for the status, or its failure, is reused.
	gpuIdleCache = 2 * time.Second
)

// gpuMark says which step the applied setting is for.
type gpuMark struct {
	Job  string    `json:"job"`
	Step int       `json:"step"`
	At   time.Time `json:"at"`
}

// gpuState is the runner's view of the GPU clocks. Its mutex covers every field.
type gpuState struct {
	// check lets one device description run at a time. It is held while the helper is asked
	// (up to 30 seconds), so it is never taken by anything that must not wait for the helper;
	// mu is never held across a call to the device.
	check    sync.Mutex
	mu       sync.Mutex
	checked  bool
	avail    bool
	reason   string
	dev      domain.GPUDevice // what the device offered when it was last described
	baseline *domain.GPUClockState
	mark     *gpuMark
	sampling bool
	latest   *domain.GPUClockState
	latestAt time.Time
	// readErr: the status reading made at latestAt failed (cleared by any good reading).
	readErr   bool
	requested *domain.GPUClockSetting
	// halt: a restore failed in a step; runJob ends the job and halts the runner.
	halt bool
}

// gpuStep is what runStep keeps for the step it runs: the setting and the sampler.
type gpuStep struct {
	eff     *domain.GPUClockSetting
	sampler *gpuSampler
}

func (r *Runner) gpuOn() bool { return r.policy() != nil && r.policy().GPUClocks }

func (r *Runner) gpuSampleEvery() time.Duration {
	if r.cfg.GPUSample > 0 {
		return r.cfg.GPUSample
	}
	return defaultGPUSample
}

func (r *Runner) gpuVerifyWait() time.Duration {
	if r.cfg.GPUVerify > 0 {
		return r.cfg.GPUVerify
	}
	return defaultGPUVerify
}

// gpuClock is the clock of the status reading's cache (gpuRefresh): the system's, unless a
// test set another (gpuNow) to step past gpuIdleCache without waiting for it.
func (r *Runner) gpuClock() time.Time {
	if r.gpuNow != nil {
		return r.gpuNow()
	}
	return time.Now()
}

func (r *Runner) gpuPollEvery() time.Duration {
	if r.cfg.GPUPoll > 0 {
		return r.cfg.GPUPoll
	}
	return defaultGPUPoll
}

// gpuReasonText says why the clocks cannot be used, in words for a refusal.
func gpuReasonText(reason string) string {
	switch reason {
	case "disabled":
		return "gpu_clocks.driver is none"
	case "no_device":
		return "no supported GPU with clock tables was found"
	case "several_devices":
		return "more than one supported GPU was found; name one in the driver's device setting"
	case "device_not_supported", "bad_device":
		return "the configured GPU device is not a supported GPU of this machine"
	case "helper_missing":
		return "the root helper is not installed (see the driver's helper setting)"
	case "checking":
		return "the device is being looked at; try again in a moment"
	case "sudo_denied":
		return "sudo does not let this user run the root helper without a password"
	}
	return "the device's clocks could not be read"
}

// gpuCheck finds the device and checks the helper, once: the answer holds until the daemon
// restarts. It reports whether gpu_clocks jobs can run, and if not, why. A caller that finds
// a description under way waits for it; mu is not held meanwhile, so the status and every
// other reader of the GPU state go on.
func (r *Runner) gpuCheck(ctx context.Context) (bool, string) {
	ok, reason, _ := r.gpuCheckDev(ctx, true)
	return ok, reason
}

// gpuCheckDev is gpuCheck that also returns the device when this call has just described it
// (nil when the answer was already known). With wait false a description that is under way
// is not waited for: the answer is "checking", which is not kept.
func (r *Runner) gpuCheckDev(ctx context.Context, wait bool) (bool, string, *domain.GPUDevice) {
	if !r.gpuOn() {
		return false, "disabled", nil
	}
	known := func() (bool, string, bool) {
		r.gpu.mu.Lock()
		defer r.gpu.mu.Unlock()
		return r.gpu.avail, r.gpu.reason, r.gpu.checked
	}
	if ok, reason, done := known(); done {
		return ok, reason, nil
	}
	if wait {
		r.gpu.check.Lock()
	} else if !r.gpu.check.TryLock() {
		return false, "checking", nil
	}
	defer r.gpu.check.Unlock()
	if ok, reason, done := known(); done {
		return ok, reason, nil
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	reason := ""
	dev, err := r.gpuc.Describe(c)
	if err != nil {
		reason = gpuReason(err)
	}
	r.gpu.mu.Lock()
	r.gpu.dev = dev
	r.gpu.checked, r.gpu.avail, r.gpu.reason = true, reason == "", reason
	r.gpu.mu.Unlock()
	if reason != "" {
		r.log.Warn("gpu_clocks is enabled but cannot be used; jobs that set gpu_clocks are refused", "reason", reason)
	} else {
		r.log.Info("gpu_clocks is available")
	}
	return reason == "", reason, &dev
}

func gpuReason(err error) string {
	if u, ok := errors.AsType[*domain.GPUUnavailable](err); ok {
		return u.Reason
	}
	return "unreadable"
}

// gpuValidate is the check a job document with gpu_clocks passes before it is queued: the
// feature is usable, and every MHz is a level the device lists (read without privilege).
func (r *Runner) gpuValidate(ctx context.Context, spec *domain.JobSpec) error {
	if !spec.GPUWants() {
		return nil
	}
	ok, reason, dev := r.gpuCheckDev(ctx, true)
	if !ok {
		return &domain.ValidationError{Problems: []string{"gpu_clocks: GPU clocks cannot be set now: " + gpuReasonText(reason)}}
	}
	if dev == nil { // the description was made earlier: the tables are read again, once
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		d, err := r.gpuc.Describe(c)
		if err != nil {
			return &domain.ValidationError{Problems: []string{"gpu_clocks: GPU clocks cannot be set now: " + gpuReasonText(gpuReason(err))}}
		}
		dev = &d
	}
	if problems := spec.GPUCheck(*dev); len(problems) > 0 {
		return &domain.ValidationError{Problems: problems}
	}
	return nil
}

// gpuStart runs when the runner starts: the availability check, and the baseline. With
// nothing of ours applied the current level and clocks are the baseline; with a setting
// still marked as applied (a crash, a restart) the stored baseline stays. Reads only.
func (r *Runner) gpuStart(work context.Context) {
	if !r.gpuOn() {
		return
	}
	ok, _ := r.gpuCheck(work)
	if raw, has, _ := r.store.GetSetting(work, keyGPUApplied); has {
		var m gpuMark
		if json.Unmarshal([]byte(raw), &m) == nil {
			r.gpu.mu.Lock()
			r.gpu.mark = &m
			r.gpu.mu.Unlock()
		}
	}
	if raw, has, _ := r.store.GetSetting(work, keyGPUBaseline); has {
		var b domain.GPUClockState
		if json.Unmarshal([]byte(raw), &b) == nil {
			r.gpu.mu.Lock()
			r.gpu.baseline = &b
			r.gpu.mu.Unlock()
		}
	}
	if !ok || r.gpuMark() != nil {
		return
	}
	c, cancel := context.WithTimeout(work, 30*time.Second)
	defer cancel()
	b, err := r.gpuc.Read(c)
	if err != nil {
		r.log.Warn("the GPU clocks could not be read at start; the baseline is read before the first use", "reason", gpuReason(err))
		return
	}
	raw, _ := json.Marshal(b)
	_ = r.store.SetSetting(work, keyGPUBaseline, string(raw))
	r.gpu.mu.Lock()
	r.gpu.baseline = &b
	r.gpu.mu.Unlock()
	r.log.Info("GPU clock baseline recorded", "level", b.Level)
}

func (r *Runner) gpuMark() *gpuMark {
	r.gpu.mu.Lock()
	defer r.gpu.mu.Unlock()
	return r.gpu.mark
}

func (r *Runner) gpuMarked(job string, step int) bool {
	m := r.gpuMark()
	return m != nil && m.Job == job && m.Step == step
}

func (r *Runner) setGPUMark(work context.Context, m *gpuMark) error {
	if m == nil {
		if err := r.store.DeleteSetting(work, keyGPUApplied); err != nil {
			return err
		}
	} else {
		raw, _ := json.Marshal(m)
		if err := r.store.SetSetting(work, keyGPUApplied, string(raw)); err != nil {
			return err
		}
	}
	r.gpu.mu.Lock()
	r.gpu.mark = m
	r.gpu.mu.Unlock()
	r.changes.bump()
	return nil
}

// gpuBaseline returns the stored baseline, reading it from the device when there is none
// (nothing applied yet). A baseline that cannot be known is the automatic level.
func (r *Runner) gpuBaseline(work context.Context) domain.GPUClockState {
	r.gpu.mu.Lock()
	b := r.gpu.baseline
	r.gpu.mu.Unlock()
	if b != nil {
		return *b
	}
	nb := domain.GPUClockState{Level: domain.GPULevelAuto}
	if st, err := r.gpuc.Read(work); err == nil {
		nb = st
	}
	raw, _ := json.Marshal(nb)
	_ = r.store.SetSetting(work, keyGPUBaseline, string(raw))
	r.gpu.mu.Lock()
	r.gpu.baseline = &nb
	r.gpu.mu.Unlock()
	return nb
}

func (r *Runner) gpuDevice() domain.GPUDevice {
	r.gpu.mu.Lock()
	defer r.gpu.mu.Unlock()
	return r.gpu.dev
}

// gpuVerify reads the device, every poll interval, until verify accepts what it shows or wait
// is over, and returns the last difference found (nil once the device shows what was asked).
// The wait between reads goes through sleep, which returns a non-empty outcome when it was cut
// short (a cancel, a stop): the polling ends at once and that outcome is returned.
func (r *Runner) gpuVerify(work context.Context, verify func(domain.GPUClockState) error, wait time.Duration, sleep func(time.Duration) string) (error, string) {
	deadline := time.Now().Add(wait)
	for {
		st, err := r.gpuc.Read(work)
		if err != nil {
			return err, ""
		}
		r.gpu.mu.Lock()
		r.gpu.latest, r.gpu.latestAt, r.gpu.readErr = &st, time.Now(), false
		r.gpu.mu.Unlock()
		verr := verify(st)
		if verr == nil || !time.Now().Before(deadline) {
			return verr, ""
		}
		if out := sleep(r.gpuPollEvery()); out != "" {
			return nil, out
		}
	}
}

// gpuSleeper is the wait of a step that has not started: it ends early when the job is
// cancelled (domain.OutcomeCancelled) or the runner stops (domain.OutcomeInterrupted).
func gpuSleeper(ctx context.Context, job *domain.Job, sig laneSig) func(time.Duration) string {
	return func(d time.Duration) string {
		t := time.NewTimer(d)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				return ""
			case id := <-sig.cancel:
				if id == job.ID {
					return domain.OutcomeCancelled
				}
			case <-ctx.Done():
				return domain.OutcomeInterrupted
			}
		}
	}
}

// gpuWorkSleep is the wait of a restore, which must finish: only the work context ends it.
func gpuWorkSleep(work context.Context) func(time.Duration) string {
	return func(d time.Duration) string {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return ""
		case <-work.Done():
			return domain.OutcomeInterrupted
		}
	}
}

// gpuApply sets the clocks a step asks for, waits out the settle time, then reads the device
// back (polling until it shows what was asked or gpu_clocks.verify_seconds is over). It
// returns the code of why the step cannot run (gpu_clocks_apply, gpu_clocks_mismatch), or,
// when a wait was cut short by a cancel or the runner's stop, that outcome.
//
// "auto" goes through the adapter's restore path, whose write can report a failure for a clock
// the driver refuses while the device does end up automatic: it is judged as a restore is, by
// the read-back (the baseline or the automatic level shows), with a warning.
func (r *Runner) gpuApply(ctx, work context.Context, job *domain.Job, i int, g *domain.GPUClockSetting, sig laneSig) (code, outcome string, rec *domain.GPUApplied) {
	dev, err := r.gpuc.Describe(work)
	if err != nil {
		r.log.Warn("GPU clocks: the device could not be described", "job", job.ID, "reason", gpuReason(err))
		return domain.CodeGPUApply, "", nil
	}
	if problems := g.Check(dev); len(problems) > 0 {
		r.log.Warn("GPU clocks: the setting does not fit the device now", "job", job.ID, "cause", strings.Join(problems, "; "))
		return domain.CodeGPUApply, "", nil
	}
	set := domain.GPUClockSetting{Level: g.Effective(dev), Clocks: g.Clocks}
	// the baseline is known before anything is written
	base := r.gpuBaseline(work)
	if err := r.setGPUMark(work, &gpuMark{Job: job.ID, Step: i, At: time.Now().UTC()}); err != nil {
		r.log.Error("GPU clocks: the applied mark could not be stored", "error", errText(err))
		return domain.CodeGPUApply, "", nil
	}
	auto := !set.Pins() && set.Level == domain.GPULevelAuto
	var applyErr error
	if err := r.gpuc.Apply(work, set); err != nil {
		if !auto {
			r.log.Warn("GPU clocks: the clocks could not be set", "job", job.ID, "cause", errText(err))
			return domain.CodeGPUApply, "", nil
		}
		applyErr = err
	}
	sleep := gpuSleeper(ctx, job, sig)
	settle := time.Duration(r.cfg.GPUSettle) * time.Second
	if job.Spec.GPUSettleS != nil {
		settle = time.Duration(*job.Spec.GPUSettleS) * time.Second
	}
	if settle > 0 {
		if out := sleep(settle); out != "" {
			return "", out, nil
		}
	}
	verify := func(st domain.GPUClockState) error { return set.Verify(dev, st) }
	if auto {
		verify = func(st domain.GPUClockState) error {
			if err := set.Verify(dev, st); err != nil {
				return domain.VerifyRestore(dev, base, st)
			}
			return nil
		}
	}
	err, out := r.gpuVerify(work, verify, r.gpuVerifyWait(), sleep)
	if out != "" {
		return "", out, nil
	}
	if err != nil {
		if applyErr != nil {
			r.log.Warn("GPU clocks: the clocks could not be set and the device does not show the automatic level", "job", job.ID, "cause", errText(applyErr), "difference", errText(err))
			return domain.CodeGPUApply, "", nil
		}
		if !errors.Is(err, domain.ErrGPUClockMismatch) {
			r.log.Warn("GPU clocks: the read-back failed", "job", job.ID, "cause", errText(err))
			return domain.CodeGPUApply, "", nil
		}
		r.log.Warn("GPU clocks: the device does not show what was asked", "job", job.ID, "step", i+1, "difference", errText(err))
		return domain.CodeGPUMismatch, "", nil
	}
	if applyErr != nil {
		r.log.Warn("GPU clocks: the write reported a failure, but the device shows the automatic level; the apply counts as done", "job", job.ID, "cause", errText(applyErr))
	}
	return "", "", &domain.GPUApplied{Level: set.Level, Clocks: set.Clocks}
}

// gpuRestore puts the baseline back and reads it back; only then is the mark cleared. A restore
// that reports a failed write (the driver refused a clock; the helper exits non-zero) is judged
// by the read-back, not by that report: when the device shows the baseline the restore is done,
// with a warning. Only a device that does not show it is a failed restore.
func (r *Runner) gpuRestore(work context.Context) error {
	base := r.gpuBaseline(work)
	dev := r.gpuDevice()
	restoreErr := r.gpuc.Restore(work, base)
	err, out := r.gpuVerify(work, func(st domain.GPUClockState) error { return domain.VerifyRestore(dev, base, st) }, r.gpuVerifyWait(), gpuWorkSleep(work))
	if out != "" {
		return work.Err()
	}
	if err != nil {
		if restoreErr != nil {
			r.log.Warn("GPU clocks: the restore failed and the device does not show the baseline", "cause", errText(restoreErr), "difference", errText(err))
			return restoreErr
		}
		return err
	}
	if restoreErr != nil {
		r.log.Warn("GPU clocks: the restore reported a failed write, but the device shows the baseline; the restore counts as done", "cause", errText(restoreErr))
	}
	return r.setGPUMark(work, nil)
}

// gpuRestoreOrFatal restores; a restore that cannot be verified is a fatal error, which
// halts the runner with an urgent notification.
func (r *Runner) gpuRestoreOrFatal(work context.Context) error {
	if err := r.gpuRestore(work); err != nil {
		r.log.Error("GPU clocks could not be restored", "cause", errText(err))
		return fatal(domain.CodeGPURestore)
	}
	r.log.Info("GPU clocks restored")
	return nil
}

// gpuRecover runs at start, after a step an earlier daemon left running was found. With a
// setting still marked as applied: if that step still runs, the clocks stay and are restored
// when it ends; otherwise they are restored now.
func (r *Runner) gpuRecover(work context.Context) error {
	if !r.gpuOn() || r.gpuMark() == nil {
		return nil
	}
	if m := r.gpuMark(); r.att != nil && r.att.job == m.Job && r.att.step == m.Step {
		r.log.Info("GPU clocks stay as they are: the step they were set for still runs", "job", m.Job)
		r.changes.bump()
		return nil
	}
	return r.gpuRestoreOrFatal(work)
}

// gpuPending restores clocks that are still marked as applied while no step runs (a retry
// after a halt, say). It runs between jobs.
func (r *Runner) gpuPending(work context.Context) error {
	if !r.gpuOn() || r.gpuMark() == nil {
		return nil
	}
	return r.gpuRestoreOrFatal(work)
}

// gpuSampler samples the clocks at 1 Hz into a step's gpu_clocks.jsonl.
type gpuSampler struct {
	stop chan struct{}
	done chan struct{}
}

// gpuBegin prepares the GPU side of a step of a job that sets gpu_clocks anywhere. It
// returns nil when the job has no GPU involvement or this is not a main-lane step, and a
// code when the step cannot run because the feature cannot be used.
func (r *Runner) gpuBegin(job *domain.Job, i int, rec *domain.StepResult, fresh bool) (*gpuStep, string) {
	if job.Spec.LaneName() != domain.LaneMain || !job.Spec.GPUWants() {
		return nil, ""
	}
	if ok, _ := r.gpuCheck(context.Background()); !ok {
		// a job queued while the feature worked, run while it does not: it does not run
		// with clocks other than it asked for
		if fresh {
			return nil, domain.CodeGPUApply
		}
		return nil, ""
	}
	g := &gpuStep{eff: job.Spec.GPUFor(i)}
	if fresh {
		rec.GPU = &domain.GPURecord{Requested: g.eff}
		rec.Error = ""
		_ = os.Remove(filepath.Join(rec.Out, "gpu_clocks.jsonl"))
	} else if rec.GPU == nil {
		rec.GPU = &domain.GPURecord{Requested: g.eff}
	}
	r.gpu.mu.Lock()
	r.gpu.requested = g.eff
	r.gpu.mu.Unlock()
	r.changes.bump()
	return g, ""
}

// gpuSampling starts the 1 Hz sampler of a step that has started.
func (r *Runner) gpuSampling(work context.Context, g *gpuStep, rec *domain.StepResult) {
	if g == nil || rec.StartedAt == nil {
		return
	}
	if err := os.MkdirAll(rec.Out, 0o755); err != nil {
		r.log.Warn("GPU clocks: the step's directory cannot be made; not sampling", "step", rec.Name)
		return
	}
	f, err := os.OpenFile(filepath.Join(rec.Out, "gpu_clocks.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		r.log.Warn("GPU clocks: the sample file cannot be opened; not sampling", "step", rec.Name)
		return
	}
	s := &gpuSampler{stop: make(chan struct{}), done: make(chan struct{})}
	g.sampler = s
	start := *rec.StartedAt
	r.gpu.mu.Lock()
	r.gpu.sampling = true
	r.gpu.mu.Unlock()
	r.changes.bump()
	take := func() {
		c, cancel := context.WithTimeout(work, 10*time.Second)
		reading, err := r.gpuc.Read(c)
		cancel()
		if err != nil {
			return
		}
		now := time.Now()
		sample := domain.GPUSample{T: now.Sub(start).Seconds(), TS: now.UTC().Format(time.RFC3339Nano), Level: reading.Level, Clocks: reading.Clocks}
		if sample.T < 0 {
			sample.T = 0
		}
		_, _ = f.WriteString(sample.Line() + "\n")
		r.gpu.mu.Lock()
		r.gpu.latest, r.gpu.latestAt, r.gpu.readErr = &reading, now, false
		r.gpu.mu.Unlock()
		r.changes.bump()
	}
	go func() {
		defer close(s.done)
		defer func() { _ = f.Close() }()
		tick := time.NewTicker(r.gpuSampleEvery())
		defer tick.Stop()
		take()
		for {
			select {
			case <-s.stop:
				take()
				return
			case <-tick.C:
				take()
			}
		}
	}()
}

// gpuLeave stops the sampler without restoring: the step is left running for the next daemon.
func (r *Runner) gpuLeave(g *gpuStep) {
	if g == nil {
		return
	}
	r.gpuStopSampler(g)
	r.gpu.mu.Lock()
	r.gpu.requested = nil
	r.gpu.mu.Unlock()
}

func (r *Runner) gpuStopSampler(g *gpuStep) {
	if g == nil || g.sampler == nil {
		return
	}
	close(g.sampler.stop)
	<-g.sampler.done
	g.sampler = nil
	r.gpu.mu.Lock()
	r.gpu.sampling = false
	r.gpu.mu.Unlock()
	r.changes.bump()
}

// gpuEnd closes the GPU side of a step that ended (any outcome): the sampler stops, the
// summary is taken from the samples, and the baseline is put back when the clocks were set
// for this step. A restore that fails marks the runner to halt.
func (r *Runner) gpuEnd(work context.Context, job *domain.Job, i int, rec *domain.StepResult, g *gpuStep) {
	if g == nil {
		return
	}
	r.gpuStopSampler(g)
	if rec.GPU != nil {
		if b, err := os.ReadFile(filepath.Join(rec.Out, "gpu_clocks.jsonl")); err == nil {
			rec.GPU.Samples, rec.GPU.Summary = domain.SummarizeGPUSamples(b)
		}
	}
	if r.gpuMarked(job.ID, i) {
		if err := r.gpuRestore(work); err != nil {
			r.log.Error("GPU clocks could not be restored after the step", "job", job.ID, "step", rec.Name, "cause", errText(err))
			r.gpu.mu.Lock()
			r.gpu.halt = true
			r.gpu.mu.Unlock()
		} else {
			r.log.Info("GPU clocks restored", "job", job.ID, "step", rec.Name)
		}
	}
	r.gpu.mu.Lock()
	r.gpu.requested = nil
	r.gpu.mu.Unlock()
	r.changes.bump()
}

// gpuTakeHalt reports, and clears, a failed restore.
func (r *Runner) gpuTakeHalt() bool {
	r.gpu.mu.Lock()
	defer r.gpu.mu.Unlock()
	h := r.gpu.halt
	r.gpu.halt = false
	return h
}

// gpuTag is a setting in the form a notification can carry (ids and numbers only).
func gpuTag(g *domain.GPUClockSetting) string {
	if g == nil {
		return ""
	}
	if !g.Pins() {
		if g.Level == "" {
			return domain.GPULevelAuto
		}
		return g.Level
	}
	var parts []string
	for _, d := range g.Domains() {
		mhz := g.Clocks[d]
		s := make([]string, len(mhz))
		for k, v := range mhz {
			s[k] = fmt.Sprint(v)
		}
		parts = append(parts, d+":"+strings.Join(s, "."))
	}
	tag := strings.Join(parts, "+")
	if !domain.IDLike(tag) {
		return "pinned"
	}
	return tag
}

// gpuQueue is the GPU clocks' part of the queue state: nil unless the feature is on (gpu_clocks.driver).
// It reads nothing from the machine: it shows the check of the device (not yet made: "checking")
// and the latest reading, which is the sampler's while a step is sampled and otherwise the
// refresher's (see gpuRefresh). When the reading failed, Reason says "clocks_unreadable" and the
// level and clocks stay empty.
func (r *Runner) gpuQueue(ctx context.Context) *domain.GPUQueue {
	if !r.gpuOn() {
		return nil
	}
	r.gpu.mu.Lock()
	checked, ok, reason := r.gpu.checked, r.gpu.avail, r.gpu.reason
	r.gpu.mu.Unlock()
	if !checked {
		return &domain.GPUQueue{Reason: "checking"}
	}
	q := &domain.GPUQueue{Available: ok, Reason: reason}
	if !ok {
		return q
	}
	dev := r.gpuDevice()
	q.Domains, q.Fixed = dev.DomainNames(), dev.FixedNames()
	r.gpu.mu.Lock()
	q.Pinned, q.Sampling, q.Requested = r.gpu.mark != nil, r.gpu.sampling, r.gpu.requested
	latest, failed := r.gpu.latest, r.gpu.readErr
	r.gpu.mu.Unlock()
	if failed && !q.Sampling {
		q.Reason = "clocks_unreadable"
		return q
	}
	if latest != nil {
		q.Level, q.Clocks = latest.Level, latest.Clocks
	}
	return q
}

// gpuRefresh is the refresher's look at the device: the check of the helper (once) and, while no
// step is sampled, a reading through the port's Read (an unprivileged read, never a write),
// made again when the last one is older than gpuIdleCache. A job without clocks is not
// touched, but the status still shows what the device does. It may take as long as the
// machine does; the status shows the last reading meanwhile.
func (r *Runner) gpuRefresh(ctx context.Context) {
	if !r.gpuOn() {
		return
	}
	if ok, _, _ := r.gpuCheckDev(ctx, true); !ok {
		return
	}
	r.gpu.mu.Lock()
	sampling, at := r.gpu.sampling, r.gpu.latestAt
	r.gpu.mu.Unlock()
	if sampling || r.gpuClock().Sub(at) <= gpuIdleCache {
		return
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	reading, err := r.gpuc.Read(c)
	cancel()
	r.gpu.mu.Lock()
	changed := false
	if err == nil {
		changed = r.gpu.readErr || r.gpu.latest == nil || r.gpu.latest.Level != reading.Level || !maps.Equal(r.gpu.latest.Clocks, reading.Clocks)
		r.gpu.latest, r.gpu.readErr = &reading, false
	} else {
		changed = !r.gpu.readErr
		r.gpu.latest, r.gpu.readErr = nil, true
	}
	r.gpu.latestAt = r.gpuClock()
	r.gpu.mu.Unlock()
	if changed {
		r.changes.bump()
	}
}

// gpuReadAt is when the status reading of the device was last made, and whether the status
// shows one that the refresher keeps up (a device in use and not sampled).
func (r *Runner) gpuReadAt() (time.Time, bool) {
	if !r.gpuOn() {
		return time.Time{}, false
	}
	r.gpu.mu.Lock()
	defer r.gpu.mu.Unlock()
	return r.gpu.latestAt, r.gpu.checked && r.gpu.avail && !r.gpu.sampling && !r.gpu.latestAt.IsZero()
}

// noClocks is the GPU port of a daemon that was given none: there is no device.
type noClocks struct{}

func (noClocks) Describe(context.Context) (domain.GPUDevice, error) {
	return domain.GPUDevice{}, &domain.GPUUnavailable{Reason: "disabled"}
}
func (noClocks) Read(context.Context) (domain.GPUClockState, error) {
	return domain.GPUClockState{}, &domain.GPUUnavailable{Reason: "disabled"}
}
func (noClocks) Apply(context.Context, domain.GPUClockSetting) error {
	return &domain.GPUUnavailable{Reason: "disabled"}
}
func (noClocks) Restore(context.Context, domain.GPUClockState) error {
	return &domain.GPUUnavailable{Reason: "disabled"}
}
