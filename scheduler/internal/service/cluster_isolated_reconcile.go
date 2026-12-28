package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// IsolatedSandboxOps is the host side of the offline isolated executor that startup
// reconciliation needs. Teardown revokes listeners and streams before killing the task, removes
// the sandbox, container, snapshot, child namespace and scratch, then runs the independent
// teardown verifier: it reports verified only when every check passed.
type IsolatedSandboxOps interface {
	Teardown(ctx context.Context, memberJobID, sandboxGeneration string) (verified bool, err error)
	// ReconcileUpload finds or re-uploads the output committed as (sinkKey, digest) and returns its
	// verified receipt (JSON).
	ReconcileUpload(ctx context.Context, memberJobID, sinkKey, digest string) (receipt string, err error)
	// CleanOrphans removes isolated containers, child namespace mounts and scratch directories no
	// job owns, and verifies they are gone.
	CleanOrphans(ctx context.Context) error
}

// ReconcileIsolated runs before workers start and before any isolated capability is advertised.
// Any failure quarantines isolated work on this node; it is never silently skipped.
func (s *Service) ReconcileIsolated(ctx context.Context, ops IsolatedSandboxOps) error {
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	ex, ok := l.(domain.IsolatedExecutor)
	if !ok {
		return nil // no isolated executor state in this store
	}
	rows, err := ex.IsolatedRowsToReconcile(ctx)
	if err != nil {
		s.QuarantineIsolated("reading isolated rows: " + err.Error())
		return err
	}
	if ops == nil {
		// Without a sandbox backend this node never ran isolated work; any row left to
		// reconcile (or a stale quarantine) cannot be cleaned, so it stays quarantined.
		if len(rows) == 0 {
			return nil
		}
		s.QuarantineIsolated("no isolated sandbox operations wired for reconciliation")
		return errors.New("isolated reconciliation: no sandbox operations")
	}
	var errs []error
	for _, r := range rows {
		if err := s.reconcileIsolatedRow(ctx, ex, ops, r); err != nil {
			errs = append(errs, fmt.Errorf("isolated job %s: %w", r.ID, err))
		}
	}
	if err := ops.CleanOrphans(ctx); err != nil {
		errs = append(errs, fmt.Errorf("isolated orphans: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		s.QuarantineIsolated(err.Error())
		return err
	}
	return nil
}

func (s *Service) reconcileIsolatedRow(ctx context.Context, ex domain.IsolatedExecutor, ops IsolatedSandboxOps, r domain.IsolatedExecRow) error {
	switch r.Reconcile() {
	case domain.ReconcileRetryTeardown:
		ok, err := ops.Teardown(ctx, r.ID, r.SandboxGeneration)
		if err != nil || !ok {
			return errors.Join(errors.New("teardown still not verified"), err)
		}
		return ex.MarkIsolatedCleanupVerified(ctx, r.ID)
	case domain.ReconcileFinishCommittedSuccess:
		receipt, err := ops.ReconcileUpload(ctx, r.ID, r.SinkKey, r.OutputDigest)
		if err != nil {
			return fmt.Errorf("reconcile upload: %w", err) // stays running; retried next start
		}
		if err := ex.RecordIsolatedSinkReceipt(ctx, r.ID, receipt); err != nil {
			return err
		}
		return s.finishAfterTeardown(ctx, ex, ops, r, domain.JobDone.String(), "")
	case domain.ReconcileFailUnknownOutcome:
		return s.finishAfterTeardown(ctx, ex, ops, r, domain.JobFailed.String(), domain.CodeDaemonRestarted)
	}
	return nil
}

// finishAfterTeardown tears the sandbox down and records the terminal state with the verified
// cleanup status; an unverified teardown is recorded as failed (which quarantines the node)
// rather than leaving the job running. A failure is never "failed before execution".
func (s *Service) finishAfterTeardown(ctx context.Context, ex domain.IsolatedExecutor, ops IsolatedSandboxOps,
	r domain.IsolatedExecRow, state, code string) error {
	ok, terr := ops.Teardown(ctx, r.ID, r.SandboxGeneration)
	cleanup := domain.CleanupVerified
	if terr != nil || !ok {
		cleanup = domain.CleanupFailed
	}
	l, _ := s.isolatedLedger()
	if err := l.FinishIsolated(ctx, r.ID, state, code, false, cleanup); err != nil {
		return err
	}
	if cleanup == domain.CleanupFailed {
		return errors.Join(errors.New("teardown not verified"), terr)
	}
	return nil
}
