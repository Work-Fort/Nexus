// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"log/slog"
	"net/url"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// jobEvents builds the job events for webhook subscribers and hands them to the sink. A nil
// sink (no webhooks) makes every call a no-op. A failure to queue an event is logged; it
// never holds up or fails the job.
type jobEvents struct {
	sink      domain.JobEventSink
	publicURL string
	now       func() time.Time
	log       *slog.Logger
}

func (e *jobEvents) on() bool { return e != nil && e.sink != nil }

// emit sends an event of typ for job with the common fields and the type's own.
func (e *jobEvents) emit(ctx context.Context, typ string, job *domain.Job, extra map[string]any) {
	if !e.on() || job == nil {
		return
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
	}
}

func (e *jobEvents) submitted(ctx context.Context, job *domain.Job) {
	extra := map[string]any{"priority": job.Priority, "lane": job.Spec.LaneName(), "attempt": job.Attempt}
	if job.RetryOf != "" {
		extra["retry_of"] = job.RetryOf
	}
	e.emit(ctx, domain.EventJobSubmitted, job, extra)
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
		e.log.Warn("job event not queued for webhooks", "job", id, "error", err)
		return
	}
	job.State = to
	switch {
	case to == domain.JobRunning:
		e.emit(ctx, domain.EventJobStarted, job, map[string]any{"attempt": job.Attempt, "lane": job.Spec.LaneName()})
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
	e.emit(ctx, domain.EventJobFinished, job, map[string]any{"error": job.Error, "error_detail": job.Run.ErrorDetail})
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
	e.emit(ctx, domain.EventJobStepFinished, job, extra)
}

func (e *jobEvents) artifactsReady(ctx context.Context, job *domain.Job) {
	if !e.on() || job.Run.Build == nil {
		return
	}
	arts := make([]map[string]any, 0, len(job.Run.Build.Artifacts))
	base := domain.JobLinks(e.publicURL, job.ID)["api"]
	for _, a := range job.Run.Build.Artifacts {
		arts = append(arts, map[string]any{"name": a.Name, "bytes": a.Bytes, "sha256": a.SHA256,
			"url": base + "/artifacts/content?name=" + url.QueryEscape(a.Name)})
	}
	e.emit(ctx, domain.EventJobArtifactsReady, job, map[string]any{"commit": job.Run.Build.Commit, "artifacts": arts, "artifact_bytes": job.Run.Build.ArtifactBytes})
}
