package service

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"nexus/internal/domain"
)

// The server journal of a job (README, "Server journal"). The window opens when the job's
// install ends (or when the restart begins) and is kept on the job's record, so a daemon
// that restarts mid-job still closes it with the original start. It closes when the job's
// last step is over, before the baseline is restored.

// journalUnit is the journal unit of the model server. A server of another engine would
// pass its own unit here.
func (r *Runner) journalUnit(*domain.Job) string { return r.cfg.ServerUnit }

func (r *Runner) journalCapBytes() int64 {
	mib := r.cfg.ServerJournalMaxMiB
	if mib <= 0 {
		mib = 256
	}
	return int64(mib) << 20
}

// openJournalWindow starts the job's window at the machine time since (a restart or install
// began then, or the steps are about to start). A window that is open already keeps its
// start; a start of the server inside it makes it a window with a load.
func (r *Runner) openJournalWindow(work context.Context, job *domain.Job, since string, load bool) {
	if !r.cfg.ServerJournal || job.Spec.Server.Stopped || job.Spec.Server.Any {
		return
	}
	run := &job.Run
	if run.ServerJournal != nil {
		run.ServerJournal.LoadInWindow = run.ServerJournal.LoadInWindow || load
		return
	}
	zone, err := r.mach.Zone(work)
	if err != nil || !domain.ValidStamp(since) {
		r.log.Warn("server journal: the machine's clock zone is unreadable", "job", job.ID)
		run.ServerJournal = &domain.ServerJournalRecord{Error: "clock_unreadable"}
		return
	}
	run.ServerJournal = &domain.ServerJournalRecord{Since: domain.StampRFC3339(since, zone), LoadInWindow: load}
}

// captureServerJournal closes the window at the job's end and has the machine save the
// journal. It never fails the job: the outcome is on the record, in the log and in the metrics.
func (r *Runner) captureServerJournal(work context.Context, job *domain.Job) {
	rec := job.Run.ServerJournal
	if rec == nil || rec.Closed() || job.Spec.Server.Stopped {
		return
	}
	fail := func(code string) {
		rec.Error, rec.Bytes, rec.Truncated, rec.Path = code, 0, false, ""
		r.log.Warn("server journal not saved", "job", job.ID, "error", code)
		r.rec.ServerJournal("error")
	}
	since, err := domain.StampFromRFC3339(rec.Since)
	if err != nil {
		fail("journal_failed")
		return
	}
	now, err := r.mach.Now(work)
	if err != nil {
		fail("clock_unreadable")
		return
	}
	zone, err := r.mach.Zone(work)
	if err != nil {
		fail("clock_unreadable")
		return
	}
	// The machine's clock counts whole seconds down: one more second keeps the last lines.
	until, err := domain.StampAdd(now, time.Second)
	if err != nil {
		fail("clock_unreadable")
		return
	}
	rec.Until = domain.StampRFC3339(until, zone)
	dest := filepath.Join(r.jobDir(job.ID), domain.ServerJournalFile)
	res, err := r.mach.ServerJournal(work, r.journalUnit(job), since, until, dest, r.journalCapBytes())
	if err != nil {
		var ce *domain.CaptureError
		code := "journal_failed"
		if errors.As(err, &ce) {
			code = ce.Code
		}
		fail(code)
		return
	}
	rec.Path, rec.Bytes, rec.Truncated = domain.ServerJournalFile, res.Bytes, res.Truncated
	outcome := "ok"
	if res.Truncated {
		outcome = "truncated"
	}
	r.rec.ServerJournal(outcome)
	r.log.Info("server journal saved", "job", job.ID, "bytes", res.Bytes, "truncated", res.Truncated, "load_in_window", rec.LoadInWindow)
}
