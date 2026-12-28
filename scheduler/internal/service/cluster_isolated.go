package service

import (
	"context"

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
	check := func() (domain.AdmitIsolatedOutcome, string) {
		if s.isoProbe == nil {
			return domain.AdmitRefusedCapability, "no isolated runtime is available on this machine"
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
	defer s.runner.admitMu.Unlock()
	return l.CancelIsolated(ctx, b)
}

// PreExecuteIsolated is Gate 2: before an admitted, pending isolated job is launched, the live
// capability is checked again; when it is gone the job fails closed (failed_pre_execution,
// isolation_unavailable) and is never run under another runtime.
func (s *Service) PreExecuteIsolated(ctx context.Context, memberJobID string, req domain.IsolationReq) error {
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	if s.isoProbe != nil {
		if ok, _ := s.isoProbe(ctx, req); ok {
			return nil
		}
	}
	if err := l.FinishIsolated(ctx, memberJobID, domain.JobFailed.String(), domain.CodeIsolationUnavailable, true, domain.CleanupVerified); err != nil {
		return err
	}
	return domain.ErrIsolationUnavailable
}
