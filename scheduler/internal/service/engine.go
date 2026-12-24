package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Engine jobs (README, "Engines"). A job whose server block names an engine runs on that
// engine instead of the baseline's model server: the baseline server is stopped exactly as
// for a job with server "stopped" (so every path that brings the server back after such a
// job brings it back after this one), and the engine runs as a transient unit of the
// machine until the job ends. The runner's machine state names the unit and the job that
// owns it, written before the unit starts. Two servers must never compete for the port:
// every path that starts the baseline server (restoreBaseline, installState, install,
// halt, the start-up of a daemon) stops the engine first.

// engineRef is an engine unit the runner may have to deal with: its unit and the settings of
// the engine it belongs to (nil for a unit the configuration no longer names).
type engineRef struct {
	unit string
	set  *domain.EngineSettings
}

// engineRefs lists the units of the configured engines, the one the runner started first
// (it may be one the configuration dropped since). Every configured engine has a unit of its
// own, so any of them may be what runs.
func (r *Runner) engineRefs() []engineRef {
	var out []engineRef
	seen := map[string]bool{}
	add := func(unit string, set *domain.EngineSettings) {
		if unit != "" && !seen[unit] {
			seen[unit] = true
			out = append(out, engineRef{unit, set})
		}
	}
	byUnit := func(unit string) *domain.EngineSettings {
		for _, name := range r.policy().EngineNames() {
			if set := r.policy().Engine(name); set.UnitName() == unit {
				return set
			}
		}
		return nil
	}
	add(r.ms.EngineUnit, byUnit(r.ms.EngineUnit))
	for _, name := range r.policy().EngineNames() {
		set := r.policy().Engine(name)
		add(set.UnitName(), set)
	}
	return out
}

// journalUnit is the journal unit of the server a job runs on: the engine's for an engine
// job, else the model server's.
func (r *Runner) journalUnit(job *domain.Job) string {
	if job.Spec.Server.Engine != "" {
		if u := r.policy().EngineUnit(job.Spec.Server.Engine); u != "" {
			return u
		}
	}
	return r.cfg.ServerUnit
}

// engineDirProblems looks at the directories a job's engine mounts (its models_dir and the
// extra mounts' sources) on the machine and says what is wrong with them, in words for the
// job document. It names no host path.
func engineDirProblems(ctx context.Context, mach domain.Machine, set *domain.EngineSettings, spec domain.ServerSpec) ([]string, error) {
	dirs := domain.EngineDirs(set, spec)
	if len(dirs) == 0 {
		return nil, nil
	}
	checks, err := mach.CheckDirs(ctx, set.ModelsRootHost, dirs)
	if err != nil {
		return nil, err
	}
	var out []string
	for i, c := range checks {
		what := "server.models_dir: " + dirs[i]
		if i > 0 {
			what = "server.models_dir: " + strings.TrimPrefix(dirs[i], dirs[0]+"/") + " under " + dirs[0] + " (the source of the engine's mount at " + set.ExtraMounts[i-1].To + ")"
		}
		switch {
		case !c.Exists:
			out = append(out, what+" is not a directory under the models root on the test machine")
		case !c.Inside:
			out = append(out, what+" resolves to a place outside the models root")
		}
	}
	return out, nil
}

// engineDirsValidate refuses a job whose engine's directories are missing or lead out of the
// models root. The runner checks again when the job starts.
func (s *Service) engineDirsValidate(ctx context.Context, spec *domain.JobSpec) error {
	set := s.policy().Engine(spec.Server.Engine)
	if set == nil || !set.JobDirMount() {
		return nil
	}
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	problems, err := engineDirProblems(c, s.runner.mach, set, spec.Server)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return &domain.ValidationError{Problems: problems}
	}
	return nil
}

// installEngine stops the baseline server, starts the job's engine and waits until it
// answers. Nothing is touched before the image is known to be on the machine. A job whose
// engine still runs from before (a daemon took the job over, or a job resumed after a hold)
// keeps it.
func (r *Runner) installEngine(ctx, work context.Context, job *domain.Job) error {
	spec := job.Spec.Server
	set := r.policy().Engine(spec.Engine)
	if set == nil {
		return &domain.JobFailure{Code: domain.CodeEngineNotConfigured}
	}
	if r.cfg.NoLocalWorkloads {
		// placement keeps engines off a node with no local workloads; this refuses one
		// should it get here (a lease's worker included)
		r.log.Error("the engine is refused: this node runs no local workloads", "job", job.ID, "engine", spec.Engine)
		return &domain.JobFailure{Code: domain.CodeEngineNoLocalWorkloads}
	}
	if r.cfg.CloudBroker {
		// placement keeps such an engine off a broker; this refuses it should it get here
		if err := set.CloudBrokerRefusal(spec.Engine); err != nil {
			r.log.Error("the engine is refused on a cloud broker", "job", job.ID, "error", errText(err))
			return &domain.JobFailure{Code: domain.CodeEngineCloudBroker}
		}
	}
	configHost := ""
	if set.TakesConfigFile() {
		var err error
		if configHost, err = r.writeEngineConfig(work, job, set, spec); err != nil {
			r.log.Error("the engine's config file could not be written", "job", job.ID, "error", errText(err))
			return err
		}
	}
	argv, err := domain.BuildEngineArgvCap(set, spec, job.ID, configHost, r.engineCapGiB(spec))
	if err != nil {
		return &domain.JobFailure{Code: domain.CodeInvalidJob}
	}
	argv = domain.WithInstanceLabel(argv, r.instance())
	if problems, err := engineDirProblems(work, r.mach, set, spec); err != nil {
		return err
	} else if len(problems) > 0 {
		r.log.Error("the engine's directories are not usable", "job", job.ID, "problems", strings.Join(problems, "; "))
		return &domain.JobFailure{Code: domain.CodeEngineModelsDir}
	}
	run, unit, ref := &job.Run, set.UnitName(), domain.EngineImageRef(set, spec)
	run.ServerSHA, run.Engine, run.EngineImage = r.cfg.BaselineSHA, spec.Engine, ref
	run.ServerFlags = strings.Join(domain.EngineRecord(set, spec), " ")
	run.EngineMounts = domain.EngineMounts(set, spec)
	run.EngineConfig = domain.EngineConfigRecordOf(set, spec)
	run.EngineContainer = set.ContainerName(job.ID)
	imageID, err := r.mach.ImageID(work, ref)
	if err != nil {
		return err
	}
	if imageID == "" {
		return &domain.JobFailure{Code: domain.CodeImageAbsent} // a local image is never pulled
	}
	if r.ms.EngineJob == job.ID {
		active, err := r.mach.EngineActive(work, unit)
		if err != nil {
			return err
		}
		if active && r.engineUp(work, set) {
			// an engine with a worker is wired to the lease it started with (it connects to its
			// workers only at start-up): another lease, or none, needs a new start
			if lease := r.leaseOf(work, job); set.Worker == nil || lease != "" && lease == r.ms.EngineLease {
				r.log.Info("the job's engine is running; keeping it", "job", job.ID, "unit", unit)
				return r.engineRecorded(work, job, imageID, false)
			}
			r.log.Info("the job's engine was started for another worker lease; starting it again", "job", job.ID, "unit", unit, "started_with", r.ms.EngineLease)
		}
	}
	// the worker comes first: it runs and answers at the link address before the engine starts
	if set.Worker != nil && job.Spec.ClusterJob {
		addr, err := r.clusterWorkers(ctx, work, job, set) // a worker on every member it holds
		if err != nil {
			return err
		}
		argv = withWorker(argv, set, addr)
		run.ServerFlags += " " + set.Worker.FlagName() + " " + addr
	} else if set.Worker != nil {
		addr, err := r.workerReady(ctx, work, job, set)
		if err != nil {
			return err
		}
		argv = withWorker(argv, set, addr)
		run.ServerFlags += " " + set.Worker.FlagName() + " " + addr
	}
	// whatever engine runs now is not this job's to use: it goes before the baseline server
	// is touched, and the job starts its own
	if err := r.stopEngine(work); err != nil {
		return err
	}
	if err := r.stopForJob(work, job); err != nil {
		return err
	}
	since, err := r.mach.Now(work)
	if err != nil {
		return err
	}
	r.openJournalWindow(work, job, since, true)
	r.ms.EngineUnit, r.ms.EngineJob, r.ms.EngineLease = unit, job.ID, ""
	if set.Worker != nil {
		r.ms.EngineLease = r.leaseOf(work, job)
	}
	if err := r.saveMS(work); err != nil {
		return err
	}
	attachBase := 0
	if set.Worker != nil && set.Worker.Attached != nil && set.Worker.Attached.WorkerLogMatches != "" {
		attachBase = r.attachBaseline(ctx, work, job, set.Worker.Attached) // the connections it has seen so far are not this start's
	}
	if err := r.mach.StartEngine(work, domain.EngineRun{Unit: unit, Argv: argv, Container: set.ContainerName(job.ID), StopTimeoutS: set.StopSeconds()}); err != nil {
		return err
	}
	r.log.Info("engine started for the job", "job", job.ID, "unit", unit, "image", ref)
	why, err := r.waitEngine(ctx, work, job, set)
	if err != nil {
		return err
	}
	if why != "" {
		r.log.Error("the engine did not come up", "job", job.ID, "unit", unit, "reason", why)
		return &domain.JobFailure{Code: why}
	}
	if err := r.checkAttached(ctx, work, job, set, attachBase); err != nil {
		return err
	}
	return r.engineRecorded(work, job, imageID, true)
}

// writeEngineConfig renders the job's config file of an engine into the job's directory on the
// test machine (through the machine port, so it works wherever the machine is) and returns its
// path there.
func (r *Runner) writeEngineConfig(ctx context.Context, job *domain.Job, set *domain.EngineSettings, spec domain.ServerSpec) (string, error) {
	dest := filepath.Join(r.jobDir(job.ID), domain.EngineConfigFile)
	return dest, r.mach.WriteFile(ctx, dest, []byte(domain.EngineConfigText(set, spec)))
}

// attachLogLines and attachLogBytes bound what the attach check reads of the engine's log.
const (
	attachLogLines = 5000
	attachLogBytes = 4 << 20
)

// workerLogCount counts the lines of the worker's log (read from the peripheral) that match the
// attach check's worker_log_matches; ok is false when the log could not be read.
func (r *Runner) workerLogCount(work context.Context, job *domain.Job, chk *domain.AttachCheck) (n int, ok bool) {
	wr := r.wk.load(work, job.ID)
	if wr == nil || wr.Lease == "" {
		return 0, false
	}
	c, cancel := context.WithTimeout(work, 10*time.Second)
	defer cancel()
	text, err := r.wk.peers.Journal(c, wr.Peer, wr.Lease)
	if err != nil {
		return 0, false
	}
	return chk.WorkerMatches(text), true
}

// attachBaselineTries bounds how often the worker's log is read for the attach check's baseline.
const attachBaselineTries = 10

// attachBaseline counts the worker's log lines that match the attach check before the engine
// starts. A read that fails is tried again (a few times, a health poll apart): with no baseline
// a connection the worker logged before this start would count as this start's, and the check
// would pass for an engine that never connected. When the log stays unreadable it is logged and
// the baseline is 0.
func (r *Runner) attachBaseline(ctx, work context.Context, job *domain.Job, chk *domain.AttachCheck) int {
	for try := 1; ; try++ {
		if n, ok := r.workerLogCount(work, job, chk); ok {
			return n
		}
		if try == attachBaselineTries {
			r.log.Warn("the worker's log could not be read before the engine's start: the attach check counts every matching line", "job", job.ID)
			return 0
		}
		select {
		case <-time.After(min(r.cfg.HealthPoll, time.Second)):
		case <-ctx.Done():
			return 0
		}
	}
}

// checkAttached is the worker attach check (the engine's worker.attached_when) after the engine
// is healthy and before the job's steps start. The head engine's log must not hold a line that
// says it did not take the worker, and the worker's log must show a line (a connection of the
// head) that was not there before the engine started: base is the count of those lines then. The
// job fails with worker_not_attached and the line, or what was missing, in its error detail.
func (r *Runner) checkAttached(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings, base int) error {
	if set.Worker == nil || set.Worker.Attached == nil {
		return nil
	}
	chk := set.Worker.Attached
	deadline := time.Now().Add(chk.Within())
	for {
		raw, err := r.mach.EngineLog(work, set.UnitName(), set.ContainerName(job.ID), attachLogLines, attachLogBytes)
		if err != nil {
			r.log.Warn("the engine's log could not be read for the worker attach check", "job", job.ID, "error", errText(err))
		}
		if line, bad := chk.HeadFailure(strings.ToValidUTF8(string(raw), "\uFFFD")); bad {
			job.Run.ErrorDetail = "the engine's log says it did not take the worker: " + clip(line, 300)
			r.log.Error("the engine did not take its worker", "job", job.ID, "line", clip(line, 300))
			return &domain.JobFailure{Code: domain.CodeWorkerNotAttached}
		}
		if chk.WorkerLogMatches == "" {
			return nil
		}
		if n, ok := r.workerLogCount(work, job, chk); ok && n > base {
			r.log.Info("the worker saw the engine connect", "job", job.ID)
			return nil
		}
		if !time.Now().Before(deadline) {
			job.Run.ErrorDetail = "no new line of the worker's log matched " + chk.WorkerLogMatches + " within " + chk.Within().String() + " of the engine's start: the engine did not connect to the worker"
			r.log.Error("the worker saw no connection from the engine", "job", job.ID)
			return &domain.JobFailure{Code: domain.CodeWorkerNotAttached}
		}
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			return &domain.JobFailure{Code: domain.CodeCancelled}
		}
		select {
		case <-time.After(min(r.cfg.HealthPoll, time.Second)):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// leaseOf is the id of the job's current worker lease ("" when it has none).
func (r *Runner) leaseOf(work context.Context, job *domain.Job) string {
	if wr := r.wk.workerOf(work, job); wr != nil {
		return wr.Lease
	}
	return ""
}

// releaseServer stops the engine of a job that gives its server up (a pause that yields, a tool's
// yield exit, a release of a paused job). The lease is released first, so that the peripheral
// does not wait for the engine to go down.
func (r *Runner) releaseServer(work context.Context, job *domain.Job) error {
	if job.Spec.Server.Engine == "" {
		return nil
	}
	settled := r.releaseLeaseEarly(work, job)
	err := r.finishEngine(work, job)
	settled()
	return err
}

// engineRecorded puts what is known about the running engine on the job's record.
func (r *Runner) engineRecorded(work context.Context, job *domain.Job, imageID string, started bool) error {
	run := &job.Run
	run.ImageID, run.Restarted, run.ServerStopped = imageID, started, true
	if !r.policy().Engine(job.Spec.Server.Engine).IsWorker() { // a worker serves no models
		if p, err := r.srv.Props(work); err == nil {
			run.Props = &p
		}
		r.recordServedModels(work, run)
	}
	if run.Since == "" {
		since, err := r.mach.Now(work)
		if err != nil {
			return err
		}
		run.Since = since
	}
	if !started {
		r.openJournalWindow(work, job, run.Since, false)
	}
	r.changes.bump()
	return nil
}

// recordServedModels asks the engine which models it serves and puts the ids on the record.
// An engine that does not say (or says nothing) is a note on the record, never a failure.
func (r *Runner) recordServedModels(work context.Context, run *domain.RunRecord) {
	var ids []string
	var err error
	for try := 0; try < 3; try++ {
		c, cancel := context.WithTimeout(work, 5*time.Second)
		ids, err = r.srv.Models(c)
		cancel()
		if err == nil && len(ids) > 0 {
			break
		}
		if try < 2 {
			time.Sleep(min(r.cfg.HealthPoll, 500*time.Millisecond))
		}
	}
	switch {
	case err != nil:
		run.ServedModels, run.ServedModelsNote = nil, "the served model name could not be read from /v1/models: "+errText(err)
		r.log.Warn("the engine's served models could not be read", "error", errText(err))
	case len(ids) == 0:
		run.ServedModels, run.ServedModelsNote = nil, "the engine lists no model at /v1/models"
	default:
		run.ServedModels, run.ServedModelsNote = ids, ""
	}
}

// waitEngine waits until the engine answers its health path. It returns a short reason
// when it does not: the engine's unit stopped (engine_exited), or the time ran out
// (engine_health_timeout). A cancel of the job ends the wait with the code cancelled; a
// stop of the daemon with ctx's error.
func (r *Runner) waitEngine(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings) (string, error) {
	unit := set.UnitName()
	deadline := time.Now().Add(set.HealthTimeout)
	floor := job.Spec.Guards.MinMemAvailableGiB
	misses := 0
	for {
		// the memory guard watches the start too: an engine that loads a model can take all
		// the memory of the machine before it answers
		if floor > 0 {
			mem, err := r.mach.MemAvailableGiB(work)
			switch {
			case err != nil:
				if misses++; misses >= r.cfg.GuardMaxReadFailures {
					return r.engineGuardTrip(work, job, domain.OutcomeGuardRead,
						fmt.Sprintf("engine start: available memory could not be read %d times in a row", misses))
				}
			default:
				misses = 0
				r.setGuard(mem, floor)
				if job.Run.EngineMinMemSeenGiB == nil || mem < *job.Run.EngineMinMemSeenGiB {
					m := mem
					job.Run.EngineMinMemSeenGiB = &m
				}
				if mem < floor {
					return r.engineGuardTrip(work, job, domain.OutcomeGuard,
						fmt.Sprintf("engine start: available memory %.1f GiB fell below the guard %.1f GiB", mem, floor))
				}
			}
		}
		if r.engineUp(work, set) {
			return "", nil
		}
		// a unit that is gone while nothing answers is an engine that died on its own
		if active, err := r.mach.EngineActive(work, unit); err == nil && !active {
			return domain.CodeEngineExited, nil
		}
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			return domain.CodeCancelled, nil
		}
		if !time.Now().Before(deadline) {
			return domain.CodeEngineHealthTimeout, nil
		}
		t := time.NewTimer(r.cfg.HealthPoll)
		select {
		case <-t.C:
		case <-r.cancelCh:
			t.Stop() // the persisted flag is read at the next turn
		case <-ctx.Done():
			t.Stop()
			return "", ctx.Err()
		}
	}
}

// engineGuardTrip stops the engine whose start tripped the memory guard and says why in the
// job's error detail. It returns the guard outcome as the failure code.
func (r *Runner) engineGuardTrip(work context.Context, job *domain.Job, outcome, detail string) (string, error) {
	r.log.Error("memory guard tripped while the engine started", "job", job.ID, "detail", detail)
	job.Run.ErrorDetail = detail
	if outcome == domain.OutcomeGuard {
		r.rec.GuardTrip("memory")
	} else {
		r.rec.GuardTrip("unreadable")
	}
	if err := r.stopEngine(work); err != nil {
		return "", err
	}
	return outcome, nil
}

// engineCapGiB is the hard memory cap of an engine's container: its claim, the memory_gib
// of the job, else what the job is charged (the baseline's claim). 0: no cap, as no memory
// policy exists and the job names no memory_gib.
func (r *Runner) engineCapGiB(spec domain.ServerSpec) float64 {
	if spec.MemoryGiB > 0 {
		return float64(spec.MemoryGiB)
	}
	return r.specClaim(&domain.JobSpec{Server: spec})
}

// stopEngine stops the engine's unit if it runs, waits until it is gone and nothing answers
// at the engine's health path any more (the port is free), and forgets the unit. It does
// nothing where no engine is configured or was ever started. A unit that does not go, or a
// server that goes on answering, is fatal: the runner halts rather than start the baseline
// server beside it.
func (r *Runner) stopEngine(work context.Context) error {
	_, err := r.stopEngineHow(work)
	return err
}

// stopEngineHow is stopEngine that also says how the job's container went: "" when none was
// left after the unit stopped (domain.StopClean to the caller), StopStopped when "podman
// stop" ended it, StopForced when "podman rm -f" had to. A container of the queue's that
// cannot be removed is fatal (engine_stop_failed): the baseline server is not started.
func (r *Runner) stopEngineHow(work context.Context) (string, error) {
	refs := r.engineRefs()
	if len(refs) == 0 {
		return "", nil
	}
	var used *domain.EngineSettings
	for _, ref := range refs {
		active, err := r.mach.EngineActive(work, ref.unit)
		if err != nil {
			return "", err
		}
		if !active {
			continue
		}
		r.log.Info("stopping the engine", "unit", ref.unit, "job", r.ms.EngineJob)
		if err := r.mach.StopEngine(work, ref.unit); err != nil {
			return "", err
		}
		if gone, err := r.engineGone(work, ref); err != nil {
			return "", err
		} else if !gone {
			r.log.Error("the engine did not stop", "unit", ref.unit)
			return "", fatal(domain.CodeEngineStop)
		}
		if ref.set != nil {
			used = ref.set
		}
	}
	// the unit is gone; its container may not be: stop it by name, remove it, verify
	how, err := r.removeContainers(work, r.ms.EngineJob, "")
	if err != nil {
		return how, err
	}
	if used == nil && r.ms.EngineJob != "" {
		for _, ref := range refs {
			if ref.unit == r.ms.EngineUnit && ref.set != nil {
				used = ref.set
			}
		}
	}
	if used != nil {
		deadline := time.Now().Add(used.HealthTimeout)
		for r.engineUp(work, used) {
			if !time.Now().Before(deadline) {
				r.log.Error("something still answers where the engine ran", "unit", used.UnitName())
				return how, fatal(domain.CodeEngineStop)
			}
			time.Sleep(r.cfg.HealthPoll)
		}
	}
	if r.ms.EngineUnit != "" || r.ms.EngineJob != "" {
		r.ms.EngineUnit, r.ms.EngineJob, r.ms.EngineLease = "", "", ""
		if err := r.saveMS(work); err != nil {
			return how, err
		}
		r.changes.bump()
	}
	return how, nil
}

// engineGone polls until the unit is no longer active, for as long as the engine may take
// to answer its health (a stop of a loaded model is not instant).
func (r *Runner) engineGone(work context.Context, ref engineRef) (bool, error) {
	wait := 30 * time.Second
	if ref.set != nil && ref.set.HealthTimeout > 0 && ref.set.HealthTimeout < wait {
		wait = ref.set.HealthTimeout
	}
	deadline := time.Now().Add(wait)
	for {
		active, err := r.mach.EngineActive(work, ref.unit)
		if err != nil || !active {
			return !active, err
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		time.Sleep(r.cfg.HealthPoll)
	}
}

// finishEngine stops the engine of a job that ends. The baseline server stays stopped
// until the usual restore (or the next job's install) starts it.
func (r *Runner) finishEngine(work context.Context, job *domain.Job) error {
	if job.Spec.Server.Engine == "" {
		return nil
	}
	how, err := r.stopEngineHow(work)
	switch {
	case err != nil && haltDetailOf(err) != "":
		job.Run.EngineStop = domain.StopFailed
	case err != nil:
		return err
	case how == "":
		job.Run.EngineStop = domain.StopClean
	default:
		job.Run.EngineStop = how
	}
	// the record says how the engine stopped, whatever came of it
	if uerr := r.store.UpdateJob(work, job); uerr != nil && err == nil {
		err = uerr
	}
	return err
}

// engineStartup deals with an engine unit a daemon left behind. One that belongs to a job
// that goes on (running, installing, collecting, restoring, or paused with the server held)
// is kept: the job is taken over with it. One nobody owns is stopped, with a log line, and
// the machine is marked so that the usual restore brings the baseline server back.
func (r *Runner) engineStartup(work context.Context) {
	refs := r.engineRefs()
	if len(refs) == 0 {
		return
	}
	owner := r.ms.EngineJob
	kept, keep := false, ""
	for _, ref := range refs {
		active, err := r.mach.EngineActive(work, ref.unit)
		if err != nil {
			r.log.Warn("the engine unit could not be looked at", "unit", ref.unit, "error", errText(err))
			return
		}
		if !active {
			continue
		}
		if owner != "" && ref.unit == r.ms.EngineUnit && r.engineOwnerLives(work, owner) {
			r.log.Info("the engine of a running job is kept; the job is taken over", "unit", ref.unit, "job", owner)
			kept = true
			if ref.set != nil {
				keep = ref.set.ContainerName(owner) // the container of a job that goes on survives the sweep
			}
			continue
		}
		r.log.Warn("an engine unit that no job owns is running; stopping it", "unit", ref.unit, "job", owner)
		r.ms.Dirty, r.ms.DirtyRestart, r.ms.ServerStopped = true, true, true
		if err := r.saveMS(work); err != nil {
			r.log.Error("save machine state", "error", err)
		}
		if err := r.stopEngine(work); err != nil {
			r.halt(work, err)
		}
		return
	}
	// containers of the queue's that no job owns (a unit that went and left its container, one
	// an earlier daemon lost track of) are removed; the kept job's container is spared
	if err := r.engineSweep(work, keep); err != nil {
		var f *domain.FatalError
		if errors.As(err, &f) {
			r.halt(work, err)
			return
		}
		r.log.Warn("the machine's containers could not be looked at", "error", errText(err))
	}
	if !kept && owner != "" {
		r.log.Info("the engine of a job is not running any more; the job starts it again", "unit", r.ms.EngineUnit, "job", owner)
		r.ms.EngineUnit, r.ms.EngineJob, r.ms.EngineLease = "", "", ""
		_ = r.saveMS(work)
	}
}

// engineOwnerLives reports whether the job that owns the engine goes on using it.
func (r *Runner) engineOwnerLives(work context.Context, id string) bool {
	job, err := r.store.GetJob(work, id)
	if err != nil {
		return false
	}
	switch job.State {
	case domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring:
		return true
	case domain.JobPaused:
		return job.Run.Pause == nil || job.Run.Pause.Server != domain.ServerYield
	}
	return false
}

// How long an answer of the engine's health is trusted by the status: longer for a healthy
// engine, shorter for one that is still loading, so that the page sees it come up.
const (
	engineProbeHealthy = 3 * time.Second
	engineProbeLoading = 700 * time.Millisecond
)

// engineStatus describes the engine that runs for a job, or nil. The health is the refresher's
// last answer (see probeEngine): the status never asks the server.
func (s *Service) engineStatus(ctx context.Context, ms domain.MachineState) *domain.EngineStatus {
	if ms.EngineJob == "" {
		return nil
	}
	job, err := s.store.GetJob(ctx, ms.EngineJob)
	if err != nil || job.Spec.Server.Engine == "" {
		return nil
	}
	st := &domain.EngineStatus{Name: job.Spec.Server.Engine, Job: job.ID, ImageTag: job.Spec.Server.ImageTag}
	if s.policy().Engine(st.Name) == nil {
		return st
	}
	s.engMu.Lock()
	st.Healthy = s.engHealthy && s.engJob == job.ID
	s.engMu.Unlock()
	return st
}

// probeEngine asks the engine's server whether it is healthy, when the last answer is older
// than its time to live, and keeps the answer for engineStatus. It runs in the refresher and
// may take as long as the machine does; one probe runs at a time.
func (s *Service) probeEngine(ctx context.Context) {
	ms, err := loadMachineState(ctx, s.store)
	if err != nil || ms.EngineJob == "" {
		s.engMu.Lock()
		s.engJob, s.engHealthy, s.engAt = "", false, time.Now() // no engine: nothing to be old
		s.engMu.Unlock()
		return
	}
	job, err := s.store.GetJob(ctx, ms.EngineJob)
	if err != nil || job.Spec.Server.Engine == "" {
		return
	}
	set := s.policy().Engine(job.Spec.Server.Engine)
	if set == nil {
		return
	}
	s.engMu.Lock()
	ttl := engineProbeLoading
	if s.engHealthy {
		ttl = engineProbeHealthy
	}
	if s.engJob != job.ID {
		s.engHealthy, s.engAt, s.engJob = false, time.Time{}, job.ID
	}
	probe := time.Since(s.engAt) > ttl && !s.engProbing
	if probe {
		s.engProbing = true
	}
	s.engMu.Unlock()
	if !probe {
		return
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	up := s.runner.engineUp(c, set)
	cancel()
	s.engMu.Lock()
	changed := s.engJob == job.ID && s.engHealthy != up
	if s.engJob == job.ID {
		s.engHealthy, s.engAt = up, time.Now()
	}
	s.engProbing = false
	s.engMu.Unlock()
	if changed {
		s.changes.bump()
	}
}
