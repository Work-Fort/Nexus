// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	isolatedLoopPoll = 2 * time.Second
	// isolatedRunLimit bounds one isolated execution, so a hung workload can never hold the
	// member's single isolated slot (and its sandbox) for ever.
	isolatedRunLimit = time.Hour
)

// isolatedRawReader reads a stored isolated job's verbatim raw document, digest-checked.
type isolatedRawReader interface {
	IsolatedHeadJob(ctx context.Context, id string) ([]byte, domain.IsolationReq, error)
}

// HoldIsolatedUntilReconciled refuses isolated admission, start and advertisement until
// ReconcileIsolated has run in this process (composition root, before any listener serves).
func (s *Service) HoldIsolatedUntilReconciled() { s.isoHold.Store(true) }

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// waitIsolated waits for a wake-up or the poll interval; false once ctx ended.
func waitIsolated(ctx context.Context, c <-chan struct{}, poll time.Duration) bool {
	if poll <= 0 {
		poll = isolatedLoopPoll
	}
	t := time.NewTimer(poll)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c:
	case <-t.C:
	}
	return ctx.Err() == nil
}

// RunIsolatedMember executes this member's admitted isolated jobs, one at a time, until ctx ends:
// Gate 2 (PreExecuteIsolated), then the pinned fixture's own launch plan through
// RunIsolatedOffline. It runs only under the trusted fixture harness; without it, it returns at
// once and nothing is ever executed. run.PolicyAllows and run.NewGeneration may be left nil.
func (s *Service) RunIsolatedMember(ctx context.Context, run IsolatedRun, poll time.Duration) {
	st := s.isoLoop
	if s.isoHarness == nil || st == nil || run.Launcher == nil || run.Ops == nil || run.Sink == nil {
		return
	}
	for {
		jobs, err := st.IsolatedPendingMemberJobs(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Error("isolated member loop", "err", err)
		}
		for _, j := range jobs {
			if ctx.Err() != nil {
				return
			}
			s.runIsolatedMemberJob(ctx, j, run)
		}
		if !waitIsolated(ctx, s.isoMemberWake, poll) {
			return
		}
	}
}

func (s *Service) runIsolatedMemberJob(ctx context.Context, j domain.IsolatedPendingJob, run IsolatedRun) {
	if err := s.PreExecuteIsolated(ctx, j.ID); err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.Warn("isolated job not started", "job", j.ID, "err", err)
		}
		return
	}
	// Claimed: from here every path must end the job, so an unresolvable plan runs as an empty
	// one, which RunIsolatedOffline fails without launching anything.
	steps, err := s.isolatedFixtureSteps(context.WithoutCancel(ctx), j)
	if err != nil {
		s.log.Error("isolated job has no pinned launch plan", "job", j.ID, "err", err)
		steps = nil
	}
	if run.PolicyAllows == nil {
		run.PolicyAllows = func() bool { return s.isoHarness != nil }
	}
	rctx, cancel := context.WithTimeout(ctx, isolatedRunLimit)
	defer cancel()
	if err := s.RunIsolatedOffline(rctx, j.ID, steps, run); err != nil {
		s.log.Warn("isolated job did not complete", "job", j.ID, "err", err)
		return
	}
	s.log.Info("isolated job completed", "job", j.ID)
}

// matchStoredFixture matches a stored isolated job's own raw document against the fixtures.
func (s *Service) matchStoredFixture(ctx context.Context, id string) (domain.TrustedFixture, error) {
	r, ok := s.isoLedger.(isolatedRawReader)
	if !ok || s.isoHarness == nil {
		return domain.TrustedFixture{}, domain.ErrFixtureMismatch
	}
	raw, _, err := r.IsolatedHeadJob(ctx, id)
	if err != nil {
		return domain.TrustedFixture{}, err
	}
	name, err := domain.MatchTrustedFixtureRaw(raw, s.isoHarness.Fixtures)
	if err != nil {
		return domain.TrustedFixture{}, err
	}
	return s.isoHarness.Fixtures[name], nil
}

// isolatedFixtureSteps is the launch plan of the fixture the stored job matches: the pinned
// template is what runs, never values copied from the job.
func (s *Service) isolatedFixtureSteps(ctx context.Context, j domain.IsolatedPendingJob) ([]IsolatedOfflineStep, error) {
	f, err := s.matchStoredFixture(ctx, j.ID)
	if err != nil {
		return nil, err
	}
	plan, err := f.LaunchSteps()
	if err != nil {
		return nil, err
	}
	steps := make([]IsolatedOfflineStep, len(plan))
	for i, p := range plan {
		steps[i] = IsolatedOfflineStep{Name: p.Name, Image: p.Image, Argv: p.Argv, Attempt: int(j.Attempt),
			Profile: p.Profile, InferenceEndpoint: p.InferenceEndpoint, Final: i == len(plan)-1}
	}
	return steps, nil
}
