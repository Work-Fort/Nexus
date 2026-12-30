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
	// ReconcileUpload finds the output committed as (sinkKey, digest) in the sink or, on an
	// authoritative absence, re-uploads the durably staged archive of sandboxGeneration after
	// rehashing it, and returns the verified receipt (JSON). A transient sink error is an error
	// and leaves the staged archive intact.
	ReconcileUpload(ctx context.Context, memberJobID, sandboxGeneration, sinkKey, digest string) (receipt string, err error)
	// DiscardStaged deletes the durably staged output archive of sandboxGeneration; it is called
	// only once the verified receipt is persisted.
	DiscardStaged(ctx context.Context, memberJobID, sandboxGeneration string) error
	// CleanStaged removes interrupted temp files and every staged archive whose (member job,
	// generation) keep rejects, and keeps every archive keep accepts untouched.
	CleanStaged(ctx context.Context, keep func(memberJobID, sandboxGeneration string) bool) error
	// CleanNetNSState removes interrupted temp files and the durable child namespace state of
	// every generation keep rejects, and keeps the state of every generation keep accepts.
	CleanNetNSState(ctx context.Context, keep func(sandboxGeneration string) bool) error
	// CleanOrphans removes isolated containers, child namespace mounts and scratch directories no
	// job owns, and verifies they are gone.
	CleanOrphans(ctx context.Context) error
}

// ErrIsolatedUploadPending: a committed success could not reach the output sink during
// reconciliation, but its sandbox teardown was verified. The job stays fenced running with its
// staged output kept and is retried on the next start; it does not quarantine the node.
var ErrIsolatedUploadPending = errors.New("isolated reconciliation: committed output upload pending")

// isolatedStartedTeardown is implemented by sandbox ops that can be told the ledger row
// progressed past namespace creation, so a vanished namespace is never taken as never created.
type isolatedStartedTeardown interface {
	TeardownStarted(ctx context.Context, memberJobID, sandboxGeneration string) (verified bool, err error)
}

// reconcileTeardown tears r's sandbox down, telling the ops when the row shows its namespace
// must have existed.
func reconcileTeardown(ctx context.Context, ops IsolatedSandboxOps, r domain.IsolatedExecRow) (bool, error) {
	if st, ok := ops.(isolatedStartedTeardown); ok && (r.WorkloadReleased || r.FinalSucceeded || r.HasEvidence) {
		return st.TeardownStarted(ctx, r.ID, r.SandboxGeneration)
	}
	return ops.Teardown(ctx, r.ID, r.SandboxGeneration)
}

// ReconcileIsolated runs before workers start and before any isolated capability is advertised.
// Any failure quarantines isolated work on this node and is never silently skipped, except a
// committed output whose upload is still pending after a verified teardown
// (ErrIsolatedUploadPending): it is returned and retried on the next start.
// activeChannelGrantRevoker is the store capability startup reconciliation uses to revoke
// every inference channel grant left active by a prior daemon lifetime.
type activeChannelGrantRevoker interface {
	RevokeActiveChannelGrants(ctx context.Context, reason string) (int, error)
}

func (s *Service) ReconcileIsolated(ctx context.Context, ops IsolatedSandboxOps) error {
	defer s.isoHold.Store(false) // reconciled, or quarantined below
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	ex, ok := l.(domain.IsolatedExecutor)
	if !ok {
		return nil // no isolated executor state in this store
	}
	// No inference channel grant from a prior daemon lifetime survives a restart: every
	// still-active grant is durably revoked before any row is reconciled.
	if gr, ok := l.(activeChannelGrantRevoker); ok {
		if _, err := gr.RevokeActiveChannelGrants(ctx, "daemon restart"); err != nil {
			s.QuarantineIsolated("revoking stale inference channel grants: " + err.Error())
			return err
		}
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
	var errs, pending []error
	for _, r := range rows {
		if err := s.reconcileIsolatedRow(ctx, ex, ops, r); err != nil {
			err = fmt.Errorf("isolated job %s: %w", r.ID, err)
			if errors.Is(err, ErrIsolatedUploadPending) {
				pending = append(pending, err)
				continue
			}
			errs = append(errs, err)
		}
	}
	if err := ops.CleanOrphans(ctx); err != nil {
		errs = append(errs, fmt.Errorf("isolated orphans: %w", err))
	}
	// Staged archives are kept only for unresolved committed successes, read after the rows
	// above were reconciled.
	if keep, err := ex.IsolatedStagedKeepSet(ctx); err != nil {
		errs = append(errs, fmt.Errorf("isolated staged keep set: %w", err))
	} else if err := ops.CleanStaged(ctx, func(id, gen string) bool {
		return keep[domain.IsolatedStagedKey{MemberJobID: id, SandboxGeneration: gen}]
	}); err != nil {
		errs = append(errs, fmt.Errorf("isolated staged outputs: %w", err))
	}
	// Durable child namespace state is kept for running rows (a verified_closed record proves a
	// committed success's teardown across restarts) and for rows whose cleanup failed.
	if keep, err := ex.IsolatedNetNSKeepSet(ctx); err != nil {
		errs = append(errs, fmt.Errorf("isolated netns keep set: %w", err))
	} else if err := ops.CleanNetNSState(ctx, func(gen string) bool { return keep[gen] }); err != nil {
		errs = append(errs, fmt.Errorf("isolated netns state: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		s.QuarantineIsolated(err.Error())
		return errors.Join(err, errors.Join(pending...))
	}
	return errors.Join(pending...)
}

func (s *Service) reconcileIsolatedRow(ctx context.Context, ex domain.IsolatedExecutor, ops IsolatedSandboxOps, r domain.IsolatedExecRow) error {
	switch r.Reconcile() {
	case domain.ReconcileRetryTeardown:
		ok, err := reconcileTeardown(ctx, ops, r)
		if err != nil || !ok {
			return errors.Join(errors.New("teardown still not verified"), err)
		}
		return ex.MarkIsolatedCleanupVerified(ctx, r.ID)
	case domain.ReconcileFinishCommittedSuccess:
		if r.SinkReceipt == "" {
			// Crash between commit and receipt: find or re-upload the staged output.
			receipt, err := ops.ReconcileUpload(ctx, r.ID, r.SandboxGeneration, r.SinkKey, r.OutputDigest)
			if err != nil {
				// Stays running; the staged archive is kept and the upload is retried next start.
				// Runtime resources are torn down now regardless.
				if ok, terr := reconcileTeardown(ctx, ops, r); terr != nil || !ok {
					return fmt.Errorf("reconcile upload: %w", errors.Join(err, errors.New("teardown not verified"), terr))
				}
				return fmt.Errorf("reconcile upload: %w: %w", ErrIsolatedUploadPending, err)
			}
			if err := ex.RecordIsolatedSinkReceipt(ctx, r.ID, receipt); err != nil {
				return err
			}
		} else if !domain.ReceiptMatchesDigest(r.SinkReceipt, r.OutputDigest) {
			// A persisted receipt for different bytes is never reused: the job stays fenced
			// running, its staged archive is kept, and the node is quarantined.
			return fmt.Errorf("persisted receipt does not match committed output digest %q: %w",
				r.OutputDigest, domain.ErrIsolatedInvalidTransition)
		} // else: crash after the receipt, before done: reuse the persisted receipt, no re-upload
		if err := s.finishAfterTeardown(ctx, ex, ops, r, domain.JobDone.String(), ""); err != nil {
			return err
		}
		if err := ops.DiscardStaged(ctx, r.ID, r.SandboxGeneration); err != nil {
			return fmt.Errorf("discard staged output: %w", err)
		}
		return nil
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
	ok, terr := reconcileTeardown(ctx, ops, r)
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
