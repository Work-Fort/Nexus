// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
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
	// held: jobs with a lifecycle event the sink refused. Their later lifecycle events are
	// not sent directly but left to reconcile, which sends them in order: a queue that comes
	// back between a refused job.started and the job's end must not get job.finished first.
	heldMu  sync.Mutex
	held    map[string]uint64 // job → heldSeq when it was held
	heldSeq uint64
}

func (e *jobEvents) hold(id string) {
	e.heldMu.Lock()
	defer e.heldMu.Unlock()
	if e.held == nil {
		e.held = map[string]uint64{}
	}
	e.heldSeq++
	e.held[id] = e.heldSeq
}

// heldUpTo is the sequence of the latest hold; a reconcile pass releases only holds up to it.
func (e *jobEvents) heldUpTo() uint64 {
	e.heldMu.Lock()
	defer e.heldMu.Unlock()
	return e.heldSeq
}

func (e *jobEvents) isHeld(id string) bool {
	e.heldMu.Lock()
	defer e.heldMu.Unlock()
	_, ok := e.held[id]
	return ok
}

// errHeld: an earlier lifecycle event of the job is still owed, so this one waits for
// reconcile.
var errHeld = errors.New("an earlier lifecycle event of the job is still owed")

// reconcileBatch bounds the jobs one reconcile pass looks at.
const reconcileBatch = 200

// eventRetryEvery is how often an owed lifecycle event is tried again.
const eventRetryEvery = 30 * time.Second

func (e *jobEvents) on() bool { return e != nil && e.sink != nil }

// common holds the fields every job event carries.
type common struct {
	meta   *commonv1.EventMeta
	labels map[string]string
	at     *timestamppb.Timestamp
	links  *nexusv1.JobLinks
}

// payload builds an event's data message from the common fields.
type payload func(job *domain.Job, c common) proto.Message

// emit sends an event of typ for job with the common fields and the type's own. A failure is
// logged and returned.
func (e *jobEvents) emit(ctx context.Context, typ string, job *domain.Job, build payload) error {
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
	links := domain.JobLinks(e.publicURL, job.ID)
	c := common{
		meta:   &commonv1.EventMeta{Source: "nexus", Subject: job.ID},
		labels: labels,
		at:     timestamppb.New(at),
		links:  &nexusv1.JobLinks{Api: links["api"], Web: links["web"]},
	}
	ev := domain.JobEvent{Type: typ, At: at, Labels: labels, JobID: job.ID, Payload: build(job, c)}
	if err := e.sink.Emit(context.WithoutCancel(ctx), ev); err != nil {
		e.log.Warn("job event not queued for webhooks", "job", job.ID, "type", typ, "error", err)
		return err
	}
	return nil
}

// lifecycle sends a lifecycle event and records it queued; a failure leaves it owed, for the
// retry pass. While an earlier lifecycle event of the job is owed, the event is not sent but
// left owed too, so reconcile sends both in order.
func (e *jobEvents) lifecycle(ctx context.Context, bit int, typ string, job *domain.Job, build payload) error {
	if !e.on() {
		return nil
	}
	if e.ledger != nil && e.isHeld(job.ID) {
		e.owed.Store(true)
		return errHeld
	}
	return e.queue(ctx, bit, typ, job, build)
}

// queue sends a lifecycle event and records it queued; a failure leaves it owed and holds
// the job's later lifecycle events back for reconcile.
func (e *jobEvents) queue(ctx context.Context, bit int, typ string, job *domain.Job, build payload) error {
	if err := e.emit(ctx, typ, job, build); err != nil {
		e.owed.Store(true)
		if e.ledger != nil {
			e.hold(job.ID)
		}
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
	before := e.heldUpTo() // a hold set after the ledger was read is not this pass's to release
	owed, err := e.ledger.JobsOwingEvents(ctx, reconcileBatch)
	if err != nil {
		e.owed.Store(true)
		return 0, err
	}
	sent := 0
	var firstErr error
	// the jobs whose events this pass sent in full no longer hold anything back; with a full
	// batch, jobs past it keep their hold, otherwise a job not owing anything has none. A
	// hold set while the pass ran (a later refusal) stays for the next pass.
	done := make(map[string]bool, len(owed))
	full := len(owed) == reconcileBatch
	defer func() {
		e.heldMu.Lock()
		defer e.heldMu.Unlock()
		for id, seq := range e.held {
			if d, seen := done[id]; seq <= before && (d || (!seen && !full)) {
				delete(e.held, id)
			}
		}
	}()
	for _, o := range owed {
		missing, job := o.Missing(), o.Job
		done[job.ID] = false
		// send queues one missing event; false: it failed, and the later ones of the job
		// wait so the receiver gets them in order
		send := func(bit int, typ string, state domain.JobState, build payload) bool {
			if missing&bit == 0 {
				return true
			}
			ev := *job
			ev.State = state
			if err := e.queue(ctx, bit, typ, &ev, build); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return false
			}
			sent++
			return true
		}
		if !send(domain.JobEventBitStarted, domain.EventJobStarted, domain.JobRunning, startedPayload) {
			continue
		}
		if job.Run.Build != nil && !send(domain.JobEventBitArtifacts, domain.EventJobArtifactsReady, domain.JobCollecting, e.artifactsPayload) {
			continue
		}
		if job.State.Terminal() && (atStart || job.FinishedAt != nil) {
			if !send(domain.JobEventBitFinished, domain.EventJobFinished, job.State, finishedPayload) {
				continue
			}
		}
		done[job.ID] = true
	}
	if full {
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
	_ = e.emit(ctx, domain.EventJobSubmitted, job, func(job *domain.Job, c common) proto.Message {
		return &nexusv1.JobSubmitted{
			Meta: c.meta, JobId: job.ID, Owner: job.Owner, Labels: c.labels, State: job.State.String(), At: c.at, Links: c.links,
			Priority: int32(job.Priority), Lane: job.Spec.LaneName(), Attempt: int32(job.Attempt), RetryOf: job.RetryOf,
		}
	})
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
		_ = e.lifecycle(ctx, domain.JobEventBitStarted, domain.EventJobStarted, job, startedPayload)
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
	_ = e.lifecycle(ctx, domain.JobEventBitFinished, domain.EventJobFinished, job, finishedPayload)
}

func startedPayload(job *domain.Job, c common) proto.Message {
	return &nexusv1.JobStarted{
		Meta: c.meta, JobId: job.ID, Owner: job.Owner, Labels: c.labels, State: job.State.String(), At: c.at, Links: c.links,
		Attempt: int32(job.Attempt), Lane: job.Spec.LaneName(), Runtime: runtimeOf(job), CloudPool: cloudPoolOf(job),
	}
}

func finishedPayload(job *domain.Job, c common) proto.Message {
	return &nexusv1.JobFinished{
		Meta: c.meta, JobId: job.ID, Owner: job.Owner, Labels: c.labels, State: job.State.String(), At: c.at, Links: c.links,
		Error: job.Error, ErrorDetail: job.Run.ErrorDetail, SinkReceipt: sinkReceipt(job),
		Runtime: runtimeOf(job), CloudPool: cloudPoolOf(job),
	}
}

// runtimeOf is the build profile runtime a job started with, "" for the default runtime
// and for jobs that are not builds.
func runtimeOf(job *domain.Job) string {
	if job.Run.Build == nil {
		return ""
	}
	return job.Run.Build.Runtime
}

// cloudPoolOf is the cloud pool that ran a job, "" for a local job.
func cloudPoolOf(job *domain.Job) string {
	return rootdomain.RuntimeKind(runtimeOf(job)).CloudPool()
}

// sinkReceipt is the output sink's receipt kept on the job; nil when the job uploaded no
// outputs (or did not end done).
func sinkReceipt(job *domain.Job) *nexusv1.OutputSinkReceipt {
	r := job.Run.SinkReceipt
	if r == nil || job.State != domain.JobDone {
		return nil
	}
	return &nexusv1.OutputSinkReceipt{Type: r.Type, Ref: r.Ref, Digest: r.Digest}
}

func (e *jobEvents) stepFinished(ctx context.Context, job *domain.Job, i int) {
	if !e.on() || i < 0 || i >= len(job.Run.Steps) {
		return
	}
	rec := job.Run.Steps[i]
	_ = e.emit(ctx, domain.EventJobStepFinished, job, func(job *domain.Job, c common) proto.Message {
		var exit *int32
		if rec.Exit != nil {
			exit = proto.Int32(int32(*rec.Exit))
		}
		return &nexusv1.JobStepFinished{
			Meta: c.meta, JobId: job.ID, Owner: job.Owner, Labels: c.labels, State: job.State.String(), At: c.at, Links: c.links,
			StepIndex: int32(i), Step: rec.Name, Tool: rec.Tool, Outcome: rec.Outcome, ExitCode: exit, Error: rec.Error,
			SkipWhen: rec.SkipResult, PassWhen: rec.PassResult,
		}
	})
}

func (e *jobEvents) artifactsReady(ctx context.Context, job *domain.Job) {
	if !e.on() || job.Run.Build == nil {
		return
	}
	_ = e.lifecycle(ctx, domain.JobEventBitArtifacts, domain.EventJobArtifactsReady, job, e.artifactsPayload)
}

func (e *jobEvents) artifactsPayload(job *domain.Job, c common) proto.Message {
	arts := make([]*nexusv1.ArtifactRef, 0, len(job.Run.Build.Artifacts))
	base := c.links.GetApi()
	for _, a := range job.Run.Build.Artifacts {
		arts = append(arts, &nexusv1.ArtifactRef{Name: a.Name, Bytes: a.Bytes, Sha256: a.SHA256,
			Url: base + "/artifacts/content?name=" + url.QueryEscape(a.Name)})
	}
	return &nexusv1.JobArtifactsReady{
		Meta: c.meta, JobId: job.ID, Owner: job.Owner, Labels: c.labels, State: job.State.String(), At: c.at, Links: c.links,
		Commit: job.Run.Build.Commit, Artifacts: arts, ArtifactBytes: job.Run.Build.ArtifactBytes,
	}
}
