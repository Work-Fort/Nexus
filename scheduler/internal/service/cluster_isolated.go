package service

import (
	"context"
	"maps"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Isolated placement v2, member side (single-authority static head only). Every call is
// serialized under the runner's admitMu and, in the ledger, one BEGIN IMMEDIATE transaction.

// IsolatedCapabilityProbe reports whether this machine can run jobs needing req right now (the
// live host capability check of Gate 1 and Gate 2). Nil: no isolated runtime is wired, and every
// isolated admission is refused REFUSED_CAPABILITY (and durably fenced).
type IsolatedCapabilityProbe func(ctx context.Context, req domain.IsolationReq) (ok bool, reason string)

// SetIsolatedCapabilityProbe wires the live capability check (composition root).
func (s *Service) SetIsolatedCapabilityProbe(p IsolatedCapabilityProbe) { s.isoProbe = p }

// SetInferenceCeilings wires the bootstrap inference endpoint allowlist (composition root,
// before any isolated work). None: every KATA_INFERENCE job is refused.
func (s *Service) SetInferenceCeilings(c map[string]domain.InferenceCeiling) {
	s.isoCeilings = maps.Clone(c)
}

func (s *Service) isolatedLedger() (domain.IsolatedLedger, error) {
	l := s.isoLedger
	if l == nil {
		return nil, &domain.ValidationError{Problems: []string{"isolated placement: this store has no isolated ledger"}}
	}
	return l, nil
}

// isolatedPreamble: cluster block present, static head (cluster.role auto fails closed), the
// binding's head is the authenticated peer, and its member is this machine.
func (s *Service) isolatedPreamble(ctx context.Context, peer string, b domain.IsolatedBinding) error {
	if err := s.requireAllJobs(ctx, "place isolated jobs as a cluster head"); err != nil {
		return err
	}
	cl := s.policy().Cluster
	if cl == nil {
		return &domain.ValidationError{Problems: []string{"cluster: this machine is not in a cluster (it has no cluster block)"}}
	}
	if cl.Role == "auto" {
		return domain.ErrIsolatedAutoHead
	}
	if peer == "" || peer != b.Head {
		return domain.ErrIsolatedHeadMismatch
	}
	if b.Member != s.cfg.MachineName {
		return &domain.ValidationError{Problems: []string{"binding.member is not this machine"}}
	}
	return nil
}

// AdmitIsolatedPlacement is Gate 1 of a member: identity, strict raw-job parse, the exact
// binding, then (inside the ledger transaction, after the replay/conflict branches) the live
// capability and capacity checks, whose refusals durably fence the attempt.
func (s *Service) AdmitIsolatedPlacement(ctx context.Context, peer string, b domain.IsolatedBinding, raw []byte, aged, replaySafe bool) (*domain.IsolatedAdmitResult, error) {
	if err := s.isolatedPreamble(ctx, peer, b); err != nil {
		return nil, err
	}
	if err := domain.ValidateIsolatedBinding(b, raw, s.cfg.MachineName); err != nil {
		return nil, err
	}
	l, err := s.isolatedLedger()
	if err != nil {
		return nil, err
	}
	r := s.runner
	r.admitMu.Lock()
	defer r.admitMu.Unlock()
	quarantined := s.isolatedQuarantined(ctx) // read before the ledger's write transaction
	check := func() (domain.AdmitIsolatedOutcome, string) {
		if s.isoProbe == nil {
			return domain.AdmitRefusedCapability, "no isolated runtime is available on this machine"
		}
		if quarantined {
			return domain.AdmitRefusedCapability, "isolated work is quarantined on this machine (an isolated teardown failed)"
		}
		if _, err := domain.PlanInferenceChannel(b.Isolation, s.isoCeilings); err != nil {
			return domain.AdmitRefusedCapability, err.Error()
		}
		if h := s.isoHarness; h != nil {
			// Direct peer admission is checked here too, never only on the head.
			if _, err := domain.MatchTrustedFixtureRaw(raw, h.Fixtures); err != nil {
				return domain.AdmitRefusedCapability, err.Error()
			}
		}
		if ok, why := s.isoProbe(ctx, b.Isolation); !ok {
			return domain.AdmitRefusedCapability, why
		}
		// Capacity: an isolated job runs nothing until its runtime is wired; until then the
		// capability probe is the gate. A probe that admits must also own capacity accounting.
		return "", ""
	}
	res, err := l.AdmitIsolated(ctx, b, raw, replaySafe, check)
	if err == nil {
		wake(s.isoMemberWake)
		s.log.Info("isolated placement", "head", b.Head, "head_job", b.HeadJob, "gen", b.HeadGeneration,
			"attempt", b.Attempt, "job", b.MemberJobID, "outcome", res.Outcome, "aged", aged)
	}
	return res, err
}

// ResolveOrFenceIsolated atomically resolves an attempt or durably fences it.
func (s *Service) ResolveOrFenceIsolated(ctx context.Context, peer string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
	if err := s.isolatedPreamble(ctx, peer, b); err != nil {
		return nil, err
	}
	if err := domain.ValidateIsolatedBindingShape(b); err != nil {
		return nil, err // never touch the ledger with a malformed binding
	}
	l, err := s.isolatedLedger()
	if err != nil {
		return nil, err
	}
	s.runner.admitMu.Lock()
	defer s.runner.admitMu.Unlock()
	return l.ResolveOrFenceIsolated(ctx, b)
}

// CancelIsolated cancels an attempt only when all 7 binding fields and the isolation match.
func (s *Service) CancelIsolated(ctx context.Context, peer string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
	if err := s.isolatedPreamble(ctx, peer, b); err != nil {
		return nil, err
	}
	if err := domain.ValidateIsolatedBindingShape(b); err != nil {
		return nil, err // never touch the ledger with a malformed binding
	}
	l, err := s.isolatedLedger()
	if err != nil {
		return nil, err
	}
	s.runner.admitMu.Lock()
	res, err := l.CancelIsolated(ctx, b)
	s.runner.admitMu.Unlock()
	if err == nil && res != nil && res.Outcome == domain.CancelRequested {
		// Interrupt the exact running execution now (blocking launch, report read or wait);
		// a committed final success answers ALREADY_COMPLETED above and is never interrupted.
		s.interruptIsolatedRun(b.MemberJobID)
	}
	return res, err
}

// PreExecuteIsolated is Gate 2: before an admitted, pending isolated job is launched, the live
// capability is checked again against the job's stored requirement; when it is gone the job
// fails closed (failed_pre_execution, isolation_unavailable) and is never run under another
// runtime. The inference channel is planned again against this node's ceilings, so a job whose
// endpoint is no longer allowlisted fails the same way. A job that is no longer pending is refused.
func (s *Service) PreExecuteIsolated(ctx context.Context, memberJobID string) error {
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	quarantined := s.isolatedQuarantined(ctx) // read before the ledger's write transaction
	// So is the job's own stored document (immutable): under the harness its whole workload must
	// still match a pinned fixture verbatim here, whatever the head or admission checked.
	var mismatch error
	if s.isoHarness != nil {
		_, mismatch = s.matchStoredFixture(ctx, memberJobID)
	}
	return l.PreExecuteIsolated(ctx, memberJobID, func(req domain.IsolationReq) bool {
		if s.isoProbe == nil || quarantined {
			return false
		}
		if mismatch != nil {
			s.log.Warn("isolated job refused at start", "job", memberJobID, "err", mismatch)
			return false
		}
		if _, err := domain.PlanInferenceChannel(req, s.isoCeilings); err != nil {
			s.log.Warn("isolated job refused at start", "job", memberJobID, "err", err)
			return false
		}
		ok, _ := s.isoProbe(ctx, req)
		return ok
	})
}

// IsolatedQuarantineSource reports whether this node's isolated ledger holds a failed cleanup.
type IsolatedQuarantineSource interface {
	IsolatedQuarantined(ctx context.Context) (bool, error)
}

// QuarantineIsolated latches the node's isolated quarantine (for example, when orphan cleanup
// failed at startup); only a restart whose reconciliation succeeds lifts it.
func (s *Service) QuarantineIsolated(reason string) {
	s.isoQuarantine.Store(true)
	s.log.Error("isolated work quarantined on this machine", "reason", reason)
}

// isolatedQuarantined fails closed: startup reconciliation still to run, a latched quarantine, a failed cleanup in the ledger or an
// unreadable ledger all quarantine isolated admission, start and advertisement.
func (s *Service) isolatedQuarantined(ctx context.Context) bool {
	if s.isoQuarantine.Load() || s.isoHold.Load() {
		return true
	}
	l, err := s.isolatedLedger()
	if err != nil {
		return true
	}
	q, ok := l.(IsolatedQuarantineSource)
	if !ok {
		return false
	}
	bad, err := q.IsolatedQuarantined(ctx)
	if err != nil || bad {
		if bad {
			s.log.Warn("isolated work quarantined: an isolated job's teardown failed")
		}
		return true
	}
	return false
}
