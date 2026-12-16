// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"log/slog"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// jobEvents builds the job events for webhook subscribers and hands them to the sink. A nil
// sink (no webhooks) makes every call a no-op. A failure to queue an event is logged; it
// never holds up or fails the job.
//
// The lifecycle events (job.started, job.artifacts_ready, job.finished) are sent at least
// once, a daemon stop or a failed queueing included: the store marks them due with the state
// change itself (SetJobState, and UpdateJob for collected artifacts), they are marked queued
// once the sink took them, and reconcile queues what is due and was not: when the runner
// starts, and after a failure.
type jobEvents struct {
	sink      domain.JobEventSink
	ledger    domain.JobEventLedger // nil: lifecycle events are sent once, without a catch-up
	publicURL string
	now       func() time.Time
	log       *slog.Logger
	// owed: a lifecycle event could not be queued (or marked); the retry pass reconciles
	owed atomic.Bool
}

// reconcileBatch bounds the jobs one reconcile pass looks at.
const reconcileBatch = 200

// eventRetryEvery is how often an owed lifecycle event is tried again.
const eventRetryEvery = 30 * time.Second

func (e *jobEvents) on() bool { return e != nil && e.sink != nil }

// emit sends an event of typ for job with the common fields and the type's own. A failure is
// logged and returned.
func (e *jobEvents) emit(ctx context.Context, typ string, job *domain.Job, extra map[string]any) error {
	if !e.on() || job == nil {
		return nil
	}
	at := time.Now().UTC()
	if e.now != nil {
		at = e.now().UTC()
	}
	labels := job.Spec.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	data := map[string]any{
		"job_id": job.ID,
		"owner":  job.Owner,
		"labels": labels,
		"state":  job.State.String(),
		"at":     at.Format(time.RFC3339Nano),
		"links":  domain.JobLinks(e.publicURL, job.ID),
	}
	for k, v := range extra {
		data[k] = v
	}
	if err := e.sink.Emit(context.WithoutCancel(ctx), domain.JobEvent{Type: typ, At: at, Labels: labels, Data: data}); err != nil {
		e.log.Warn("job event not queued for webhooks", "job", job.ID, "type", typ, "error", err)
		return err
	}
	return nil
}

// lifecycle sends a lifecycle event and records it queued; a failure leaves it owed, for the
// retry pass.
func (e *jobEvents) lifecycle(ctx context.Context, bit int, typ string, job *domain.Job, extra map[string]any) error {
	if !e.on() {
		return nil
	}
	if err := e.emit(ctx, typ, job, extra); err != nil {
		e.owed.Store(true)
		return err
	}
	if e.ledger == nil {
		return nil
	}
	if err := e.ledger.MarkJobEventsQueued(context.WithoutCancel(ctx), job.ID, bit); err != nil {
		e.owed.Store(true)
		e.log.Warn("job event queued but not recorded; it may be sent again", "job", job.ID, "type", typ, "error", err)
		return err
	}
	return nil
}

// reconcile queues the lifecycle events that are due and were not queued, in their order per
// job (started, artifacts_ready, finished). atStart: the daemon is starting, so a job whose
// end state was saved but whose finish time was not gets job.finished now; later, such a job
// is left to the call that records its end (finishedLate). It returns how many events it
// queued.
func (e *jobEvents) reconcile(ctx context.Context, atStart bool) (int, error) {
	if !e.on() || e.ledger == nil {
		return 0, nil
	}
	e.owed.Store(false)
	owed, err := e.ledger.JobsOwingEvents(ctx, reconcileBatch)
	if err != nil {
		e.owed.Store(true)
		return 0, err
	}
	sent := 0
	var firstErr error
	for _, o := range owed {
		missing, job := o.Missing(), o.Job
		// send queues one missing event; false: it failed, and the later ones of the job
		// wait so the receiver gets them in order
		send := func(bit int, typ string, state domain.JobState, extra func(*domain.Job) map[string]any) bool {
			if missing&bit == 0 {
				return true
			}
			ev := *job
			ev.State = state
			if err := e.lifecycle(ctx, bit, typ, &ev, extra(&ev)); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return false
			}
			sent++
			return true
		}
		if !send(domain.JobEventBitStarted, domain.EventJobStarted, domain.JobRunning, startedExtra) {
			continue
		}
		if job.Run.Build != nil && !send(domain.JobEventBitArtifacts, domain.EventJobArtifactsReady, domain.JobCollecting, e.artifactsExtra) {
			continue
		}
		if job.State.Terminal() && (atStart || job.FinishedAt != nil) {
			send(domain.JobEventBitFinished, domain.EventJobFinished, job.State, finishedExtra)
		}
	}
	if len(owed) == reconcileBatch {
		e.owed.Store(true) // a full batch: the next pass goes on
	}
	if sent > 0 {
		e.log.Info("queued job events that a stop or a failure had kept back", "events", sent)
	}
	return sent, firstErr
}

// retry reconciles every interval while an event is owed, until ctx ends.
func (e *jobEvents) retry(ctx context.Context, every time.Duration) {
	if !e.on() || e.ledger == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if e.owed.Load() {
				if _, err := e.reconcile(ctx, false); err != nil {
					e.log.Warn("job events still not queued; trying again later", "error", err)
				}
			}
		}
	}
}

func (e *jobEvents) submitted(ctx context.Context, job *domain.Job) {
	extra := map[string]any{"priority": job.Priority, "lane": job.Spec.LaneName(), "attempt": job.Attempt}
	if job.RetryOf != "" {
		extra["retry_of"] = job.RetryOf
	}
	_ = e.emit(ctx, domain.EventJobSubmitted, job, extra)
}

// stateChanged is told every state the job state machine moves a job to. A job that enters
// running sends job.started; one that ends sends job.finished, once its end (error, finish
// time) is recorded: the callers that record it after the transition send it themselves
// (finishedLate).
func (e *jobEvents) stateChanged(ctx context.Context, store domain.JobStore, id string, to domain.JobState) {
	if !e.on() || (to != domain.JobRunning && !to.Terminal()) {
		return
	}
	job, err := store.GetJob(ctx, id)
	if err != nil {
		e.owed.Store(true) // the store marked the event due; the retry pass sends it
		e.log.Warn("job event not queued for webhooks", "job", id, "error", err)
		return
	}
	job.State = to
	switch {
	case to == domain.JobRunning:
		_ = e.lifecycle(ctx, domain.JobEventBitStarted, domain.EventJobStarted, job, startedExtra(job))
	case job.FinishedAt != nil:
		e.finished(ctx, job)
	}
}

// finishedLate sends job.finished for a job whose end was recorded after its transition.
func (e *jobEvents) finishedLate(ctx context.Context, job *domain.Job) {
	if e.on() && job != nil && job.State.Terminal() {
		e.finished(ctx, job)
	}
}

func (e *jobEvents) finished(ctx context.Context, job *domain.Job) {
	_ = e.lifecycle(ctx, domain.JobEventBitFinished, domain.EventJobFinished, job, finishedExtra(job))
}

func startedExtra(job *domain.Job) map[string]any {
	return map[string]any{"attempt": job.Attempt, "lane": job.Spec.LaneName()}
}

func finishedExtra(job *domain.Job) map[string]any {
	return map[string]any{"error": job.Error, "error_detail": job.Run.ErrorDetail}
}

func (e *jobEvents) stepFinished(ctx context.Context, job *domain.Job, i int) {
	if !e.on() || i < 0 || i >= len(job.Run.Steps) {
		return
	}
	rec := job.Run.Steps[i]
	var exit any
	if rec.Exit != nil {
		exit = *rec.Exit
	}
	extra := map[string]any{"step_index": i, "step": rec.Name, "tool": rec.Tool, "outcome": rec.Outcome, "exit_code": exit, "error": rec.Error}
	if rec.SkipResult != "" {
		extra["skip_when"] = rec.SkipResult
	}
	if rec.PassResult != "" {
		extra["pass_when"] = rec.PassResult
	}
	_ = e.emit(ctx, domain.EventJobStepFinished, job, extra)
}

func (e *jobEvents) artifactsReady(ctx context.Context, job *domain.Job) {
	if !e.on() || job.Run.Build == nil {
		return
	}
	_ = e.lifecycle(ctx, domain.JobEventBitArtifacts, domain.EventJobArtifactsReady, job, e.artifactsExtra(job))
}

func (e *jobEvents) artifactsExtra(job *domain.Job) map[string]any {
	arts := make([]map[string]any, 0, len(job.Run.Build.Artifacts))
	base := domain.JobLinks(e.publicURL, job.ID)["api"]
	for _, a := range job.Run.Build.Artifacts {
		arts = append(arts, map[string]any{"name": a.Name, "bytes": a.Bytes, "sha256": a.SHA256,
			"url": base + "/artifacts/content?name=" + url.QueryEscape(a.Name)})
	}
	return map[string]any{"commit": job.Run.Build.Commit, "artifacts": arts, "artifact_bytes": job.Run.Build.ArtifactBytes}
}
