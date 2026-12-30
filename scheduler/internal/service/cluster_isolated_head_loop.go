// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	// isolatedPlaceWithin: a head job no member can take for this long fails closed.
	isolatedPlaceWithin = 2 * time.Minute
	// isolatedMaxFences: a generation refused this often by members that advertised the capability
	// fails closed instead of being offered for ever.
	isolatedMaxFences = 5

	codeIsolatedFixtureMismatch = "isolated_fixture_mismatch"
	codeIsolatedAttemptFailed   = "isolated_attempt_failed"
)

// IsolatedHeadLoop configures RunIsolatedHead; zero values take the defaults.
type IsolatedHeadLoop struct {
	Poll        time.Duration
	PlaceWithin time.Duration
}

// RunIsolatedHead drives this static head's isolated jobs until ctx ends: it dispatches each to a
// member through the coordinator (v2 routes only), resolves its attempts, ends the head job with
// the attempt's outcome and sends job.finished with the stored head job id. It runs only under the
// trusted fixture harness and a static head; it writes isolated storage only, never Raft state.
func (s *Service) RunIsolatedHead(ctx context.Context, o IsolatedHeadLoop) {
	st, c := s.isoLoop, s.isoHead
	if s.isoHarness == nil || st == nil || c == nil || c.static() != nil {
		return
	}
	if o.PlaceWithin <= 0 {
		o.PlaceWithin = isolatedPlaceWithin
	}
	last := map[string]string{} // the last problem logged per job, so a poll repeats none
	for {
		jobs, err := st.IsolatedOpenHeadJobs(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Error("isolated head loop", "err", err)
		}
		open := make(map[string]string, len(jobs))
		for _, j := range jobs {
			if ctx.Err() != nil {
				return
			}
			if err := s.advanceIsolatedHeadJob(ctx, st, c, j, o.PlaceWithin); err != nil && ctx.Err() == nil {
				open[j.ID] = err.Error()
				if last[j.ID] != err.Error() {
					s.log.Warn("isolated head job not advanced", "job", j.ID, "err", err)
				}
			}
		}
		last = open
		s.sendIsolatedFinished(ctx, st)
		if !waitIsolated(ctx, s.isoHeadWake, o.Poll) {
			return
		}
	}
}

// currentIsolatedAttempt is the recorded resolution of the intent's current attempt, or nil.
func currentIsolatedAttempt(in domain.IsolatedHeadIntent, hist []domain.IsolatedHistoryEntry) *domain.StoredIsolatedAttempt {
	for _, e := range hist {
		if in.Binding != nil && e.Binding.Equal(*in.Binding) {
			return e.Resolved
		}
	}
	return nil
}

// isolatedAttemptSettled: the attempt was fenced, or was admitted and has ended.
func isolatedAttemptSettled(in domain.IsolatedHeadIntent, a *domain.StoredIsolatedAttempt) bool {
	return !in.Uncertain && a != nil &&
		(a.Status == domain.IsolatedFencedNeverAdmitted || domain.IsolatedStateTerminal(strings.ToLower(a.JobState)))
}

// advanceIsolatedHeadJob makes the next decision about one open head job.
func (s *Service) advanceIsolatedHeadJob(ctx context.Context, st domain.IsolatedLoopStore, c *IsolatedHeadCoordinator, j domain.IsolatedOpenHeadJob, placeWithin time.Duration) error {
	in, err := c.store.IsolatedHeadIntent(ctx, j.ID)
	if err != nil {
		return err
	}
	hist, err := c.store.IsolatedHistory(ctx, j.ID, in.HeadGeneration)
	if err != nil {
		return err
	}
	cur := currentIsolatedAttempt(in, hist)
	if in.Binding != nil && !isolatedAttemptSettled(in, cur) {
		// An operator cancel is sent again until the attempt has ended (cancels are idempotent), so
		// one that did not reach the member is never lost.
		ask := c.Resolve
		if in.CancelRequested {
			ask = c.Cancel
		}
		if in, err = ask(ctx, j.ID); err != nil {
			return err
		}
		if hist, err = c.store.IsolatedHistory(ctx, j.ID, in.HeadGeneration); err != nil {
			return err
		}
		if cur = currentIsolatedAttempt(in, hist); !isolatedAttemptSettled(in, cur) {
			return nil // admitted and still running: look again at the next poll
		}
	}
	finish := func(state domain.JobState, code string) error {
		if err := st.FinishIsolatedHeadJob(ctx, j.ID, in, state.String(), code); err != nil {
			return err
		}
		s.log.Info("isolated head job ended", "job", j.ID, "gen", in.HeadGeneration, "attempt", in.Attempt, "state", state.String(), "code", code)
		return nil
	}
	if in.Completed {
		return finish(domain.JobDone, "")
	}
	if cur != nil && cur.Status == domain.IsolatedAdmitted && AuthorizeIsolatedDispatch(in, hist) != nil {
		switch strings.ToLower(cur.JobState) {
		case domain.JobCancelled.String():
			return finish(domain.JobCancelled, "")
		case domain.JobFailed.String():
			code := cur.ErrorCode
			if code == "" {
				code = codeIsolatedAttemptFailed
			}
			return finish(domain.JobFailed, code)
		}
		return fmt.Errorf("%w: attempt %d ended %s without an adoptable completion", ErrIsolatedAnswerRejected, in.Attempt, cur.JobState)
	}
	if in.CancelRequested {
		return finish(domain.JobCancelled, "")
	}
	raw, iso, err := c.store.IsolatedHeadJob(ctx, j.ID)
	if err != nil {
		return err
	}
	if _, err := domain.MatchTrustedFixtureRaw(raw, s.isoHarness.Fixtures); err != nil {
		return finish(domain.JobFailed, codeIsolatedFixtureMismatch) // the pins changed since the submit
	}
	fences := 0
	for _, e := range hist {
		if e.Resolved != nil && e.Resolved.Status == domain.IsolatedFencedNeverAdmitted {
			fences++
		}
	}
	if fences >= isolatedMaxFences {
		return finish(domain.JobFailed, domain.CodeIsolationUnavailable)
	}
	return s.placeIsolatedHeadJob(ctx, c, j, iso, placeWithin, finish)
}

// placeIsolatedHeadJob offers the job to each member in turn until one is sent the attempt. Only
// a member without the capability is passed over: any other answer leaves an attempt to resolve.
func (s *Service) placeIsolatedHeadJob(ctx context.Context, c *IsolatedHeadCoordinator, j domain.IsolatedOpenHeadJob,
	iso domain.IsolationReq, placeWithin time.Duration, finish func(domain.JobState, string) error) error {
	why := error(ErrIsolatedNoCapability)
	if cl := s.policy().Cluster; cl != nil {
		for _, m := range cl.Members {
			if m == s.cfg.MachineName {
				continue
			}
			in, err := c.Dispatch(ctx, j.ID, m, nil, iso)
			if errors.Is(err, ErrIsolatedNoCapability) {
				why = fmt.Errorf("member %s: %w", m, err)
				continue
			}
			if err == nil {
				s.log.Info("isolated head job dispatched", "job", j.ID, "member", m, "gen", in.HeadGeneration, "attempt", in.Attempt)
			}
			return err
		}
	}
	if time.Since(j.ChangedAt) > placeWithin {
		return finish(domain.JobFailed, domain.CodeIsolationUnavailable)
	}
	return why
}

// isolatedEventError is the error a job.finished of an isolated job carries. The event only
// triggers a read: the outcome, receipt and evidence are served by GET /v1/jobs/{id}, behind the
// submitter boundary that a webhook subscription does not have.
const isolatedEventError = "isolated execution failed"

// sendIsolatedFinished queues every owed job.finished, at least once, under the stored head job
// id. A generation requeued before its event was queued is covered by its successor's.
func (s *Service) sendIsolatedFinished(ctx context.Context, st domain.IsolatedLoopStore) {
	owed, err := st.IsolatedHeadJobsOwingFinished(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("isolated job events", "err", err)
		}
		return
	}
	for _, o := range owed {
		state, err := domain.ParseJobState(o.State)
		if err != nil {
			s.log.Error("isolated job event", "job", o.ID, "err", err)
			continue
		}
		var doc struct {
			Owner  string            `json:"owner"`
			Labels map[string]string `json:"labels"`
		}
		_ = json.Unmarshal(o.Raw, &doc) // bookkeeping only; checked at submit
		at := o.FinishedAt
		job := &domain.Job{ID: o.ID, Owner: doc.Owner, State: state, FinishedAt: &at,
			Spec: domain.JobSpec{ID: o.ID, Owner: doc.Owner, Labels: doc.Labels}}
		if state == domain.JobFailed {
			job.Error = isolatedEventError
		}
		if err := s.runner.events.emit(ctx, domain.EventJobFinished, job, finishedPayload); err != nil {
			continue // logged by emit; still owed, so the next poll tries again
		}
		if err := st.MarkIsolatedFinishedQueued(context.WithoutCancel(ctx), o.ID, o.Generation); err != nil {
			s.log.Warn("isolated job.finished queued but not recorded; it may be sent again", "job", o.ID, "err", err)
		}
	}
}
