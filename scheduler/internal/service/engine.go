package service

import (
	"context"
	"strings"
	"time"

	"nexus/internal/domain"
)

// Engine jobs (README, "Engines"). A job whose server block names an engine runs on that
// engine instead of the baseline's model server: the baseline server is stopped exactly as
// for a job with server "stopped" (so every path that brings the server back after such a
// job brings it back after this one), and the engine runs as a transient unit of the
// machine until the job ends. The runner's machine state names the unit and the job that
// owns it, written before the unit starts. Two servers must never compete for the port:
// every path that starts the baseline server (restoreBaseline, installState, install,
// halt, the start-up of a daemon) stops the engine first.

// engineUnit is the engine's unit as far as the runner knows it: the one it started, else
// the one the configuration names ("" when there is none).
func (r *Runner) engineUnit() (string, *domain.EngineSettings) {
	for _, name := range domain.KnownEngines() {
		if set := r.cfg.Policy.Engine(name); set != nil {
			if r.ms.EngineUnit != "" {
				return r.ms.EngineUnit, set
			}
			return set.UnitName(), set
		}
	}
	return r.ms.EngineUnit, nil
}

// journalUnit is the journal unit of the server a job runs on: the engine's for an engine
// job, else the model server's.
func (r *Runner) journalUnit(job *domain.Job) string {
	if job.Spec.Server.Engine != "" {
		if u := r.cfg.Policy.EngineUnit(job.Spec.Server.Engine); u != "" {
			return u
		}
	}
	return r.cfg.ServerUnit
}

// installEngine stops the baseline server, starts the job's engine and waits until it
// answers. Nothing is touched before the image is known to be on the machine. A job whose
// engine still runs from before (a daemon took the job over, or a job resumed after a hold)
// keeps it.
func (r *Runner) installEngine(ctx, work context.Context, job *domain.Job) error {
	spec := job.Spec.Server
	set := r.cfg.Policy.Engine(spec.Engine)
	if set == nil {
		return &domain.JobFailure{Code: domain.CodeEngineNotConfigured}
	}
	argv, err := domain.BuildEngineArgv(set, spec)
	if err != nil {
		return &domain.JobFailure{Code: domain.CodeInvalidJob}
	}
	run, unit, ref := &job.Run, set.UnitName(), domain.EngineImageRef(set, spec)
	run.ServerSHA, run.Engine, run.EngineImage = r.cfg.BaselineSHA, spec.Engine, ref
	run.ServerFlags = strings.Join(domain.EngineCommand(set, spec), " ")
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
		if active && r.srv.HealthyAt(work, set.HealthPath) {
			r.log.Info("the job's engine is running; keeping it", "job", job.ID, "unit", unit)
			return r.engineRecorded(work, job, imageID, false)
		}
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
	r.ms.EngineUnit, r.ms.EngineJob = unit, job.ID
	if err := r.saveMS(work); err != nil {
		return err
	}
	if err := r.mach.StartEngine(work, domain.EngineRun{Unit: unit, Argv: argv}); err != nil {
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
	return r.engineRecorded(work, job, imageID, true)
}

// engineRecorded puts what is known about the running engine on the job's record.
func (r *Runner) engineRecorded(work context.Context, job *domain.Job, imageID string, started bool) error {
	run := &job.Run
	run.ImageID, run.Restarted, run.ServerStopped = imageID, started, true
	if p, err := r.srv.Props(work); err == nil {
		run.Props = &p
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

// waitEngine waits until the engine answers its health path. It returns a short reason
// when it does not: the engine's unit stopped (engine_exited), or the time ran out
// (engine_health_timeout). A cancel of the job ends the wait with the code cancelled; a
// stop of the daemon with ctx's error.
func (r *Runner) waitEngine(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings) (string, error) {
	unit := set.UnitName()
	deadline := time.Now().Add(set.HealthTimeout)
	for {
		if r.srv.HealthyAt(work, set.HealthPath) {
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

// stopEngine stops the engine's unit if it runs, waits until it is gone and nothing answers
// at the engine's health path any more (the port is free), and forgets the unit. It does
// nothing where no engine is configured or was ever started. A unit that does not go, or a
// server that goes on answering, is fatal: the runner halts rather than start the baseline
// server beside it.
func (r *Runner) stopEngine(work context.Context) error {
	unit, set := r.engineUnit()
	if unit == "" {
		return nil
	}
	active, err := r.mach.EngineActive(work, unit)
	if err != nil {
		return err
	}
	if active {
		r.log.Info("stopping the engine", "unit", unit, "job", r.ms.EngineJob)
		if err := r.mach.StopEngine(work, unit); err != nil {
			return err
		}
		if gone, err := r.engineGone(work, unit); err != nil {
			return err
		} else if !gone {
			r.log.Error("the engine did not stop", "unit", unit)
			return fatal(domain.CodeEngineStop)
		}
	}
	if (active || r.ms.EngineJob != "") && set != nil {
		deadline := time.Now().Add(set.HealthTimeout)
		for r.srv.HealthyAt(work, set.HealthPath) {
			if !time.Now().Before(deadline) {
				r.log.Error("something still answers where the engine ran", "unit", unit)
				return fatal(domain.CodeEngineStop)
			}
			time.Sleep(r.cfg.HealthPoll)
		}
	}
	if r.ms.EngineUnit != "" || r.ms.EngineJob != "" {
		r.ms.EngineUnit, r.ms.EngineJob = "", ""
		if err := r.saveMS(work); err != nil {
			return err
		}
		r.changes.bump()
	}
	return nil
}

// engineGone polls until the unit is no longer active, for as long as the engine may take
// to answer its health (a stop of a loaded model is not instant).
func (r *Runner) engineGone(work context.Context, unit string) (bool, error) {
	wait := 30 * time.Second
	if _, set := r.engineUnit(); set != nil && set.HealthTimeout > 0 && set.HealthTimeout < wait {
		wait = set.HealthTimeout
	}
	deadline := time.Now().Add(wait)
	for {
		active, err := r.mach.EngineActive(work, unit)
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
	return r.stopEngine(work)
}

// engineStartup deals with an engine unit a daemon left behind. One that belongs to a job
// that goes on (running, installing, collecting, restoring, or paused with the server held)
// is kept: the job is taken over with it. One nobody owns is stopped, with a log line, and
// the machine is marked so that the usual restore brings the baseline server back.
func (r *Runner) engineStartup(work context.Context) {
	unit, _ := r.engineUnit()
	if unit == "" {
		return
	}
	active, err := r.mach.EngineActive(work, unit)
	if err != nil {
		r.log.Warn("the engine unit could not be looked at", "unit", unit, "error", errText(err))
		return
	}
	owner := r.ms.EngineJob
	if !active {
		if owner != "" {
			r.log.Info("the engine of a job is not running any more; the job starts it again", "unit", unit, "job", owner)
			r.ms.EngineUnit, r.ms.EngineJob = "", ""
			_ = r.saveMS(work)
		}
		return
	}
	if owner != "" && r.engineOwnerLives(work, owner) {
		r.log.Info("the engine of a running job is kept; the job is taken over", "unit", unit, "job", owner)
		return
	}
	r.log.Warn("an engine unit that no job owns is running; stopping it", "unit", unit, "job", owner)
	r.ms.Dirty, r.ms.DirtyRestart, r.ms.ServerStopped = true, true, true
	if err := r.saveMS(work); err != nil {
		r.log.Error("save machine state", "error", err)
	}
	if err := r.stopEngine(work); err != nil {
		r.halt(work, err)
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

// engineStatus describes the engine that runs for a job, or nil. The health is asked of the
// server at most every few seconds, whatever the number of pages that ask for the status.
func (s *Service) engineStatus(ctx context.Context, ms domain.MachineState) *domain.EngineStatus {
	if ms.EngineJob == "" {
		return nil
	}
	job, err := s.store.GetJob(ctx, ms.EngineJob)
	if err != nil || job.Spec.Server.Engine == "" {
		return nil
	}
	st := &domain.EngineStatus{Name: job.Spec.Server.Engine, Job: job.ID, ImageTag: job.Spec.Server.ImageTag}
	set := s.cfg.Policy.Engine(st.Name)
	if set == nil {
		return st
	}
	s.engMu.Lock()
	defer s.engMu.Unlock()
	ttl := engineProbeLoading
	if s.engHealthy {
		ttl = engineProbeHealthy
	}
	if time.Since(s.engAt) > ttl || s.engJob != job.ID {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		s.engHealthy, s.engAt, s.engJob = s.runner.srv.HealthyAt(c, set.HealthPath), time.Now(), job.ID
		cancel()
	}
	st.Healthy = s.engHealthy
	return st
}
