package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
)

var _ domain.IsolatedLedger = (*Store)(nil)

// immediate runs fn in a BEGIN IMMEDIATE transaction on one connection, so the isolated
// ledger's Admit, ResolveOrFence and Cancel are serialized against each other and every writer.
func (s *Store) immediate(ctx context.Context, fn func(c *sql.Conn) error) (err error) {
	c, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err = c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_, _ = c.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
			return
		}
		_, err = c.ExecContext(ctx, "COMMIT")
	}()
	return fn(c)
}

type attemptRow struct {
	b                 domain.IsolatedBinding
	status            domain.IsolatedAttemptStatus
	state, errCode    string
	failedPre, replay bool
	cleanup           string
	evidence, sink    string
	hypervisor        string
	hasJob            bool
}

func (r attemptRow) stored() domain.StoredIsolatedAttempt {
	return domain.StoredIsolatedAttempt{
		Binding: r.b, Status: r.status, JobState: r.state, ErrorCode: r.errCode,
		FailedPreExecution: r.failedPre, CleanupStatus: r.cleanup, ReplaySafe: r.replay,
		IsolationEvidence: r.evidence, SinkReceipt: r.sink, VerifiedHypervisor: r.hypervisor,
	}
}

const attemptSelect = `SELECT a.head, a.head_job, a.head_generation, a.attempt, a.member, a.member_job_id,
  a.job_digest, a.isolation_json, a.status,
  COALESCE(j.state, ''), COALESCE(j.error, ''), COALESCE(j.failed_pre_execution, 0),
  COALESCE(j.replay_safe, 0), COALESCE(j.cleanup_status, ''),
  COALESCE(NULLIF(j.isolation_evidence_json, '[]'), ''), COALESCE(j.sink_receipt_json, ''),
  COALESCE(j.verified_hypervisor, ''), j.id IS NOT NULL
  FROM isolated_placement_attempts a LEFT JOIN isolated_jobs j ON j.id = a.member_job_id `

func scanAttempts(rows *sql.Rows) ([]attemptRow, error) {
	defer func() { _ = rows.Close() }()
	var out []attemptRow
	for rows.Next() {
		var r attemptRow
		var iso string
		if err := rows.Scan(&r.b.Head, &r.b.HeadJob, &r.b.HeadGeneration, &r.b.Attempt, &r.b.Member,
			&r.b.MemberJobID, &r.b.JobDigest, &iso, &r.status, &r.state, &r.errCode, &r.failedPre,
			&r.replay, &r.cleanup, &r.evidence, &r.sink, &r.hypervisor, &r.hasJob); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(iso), &r.b.Isolation); err != nil {
			return nil, fmt.Errorf("isolated attempt %s: isolation: %w", r.b.MemberJobID, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ledgerView is what one transaction reads about a binding: the attempt at its key, the row
// holding its member_job_id, and every other attempt of (head, head_job, head_generation).
type ledgerView struct {
	exact  *attemptRow
	byID   *attemptRow
	others []domain.StoredIsolatedAttempt
	live   bool // another attempt of the generation is admitted and not failed/cancelled
}

func readLedger(ctx context.Context, c *sql.Conn, b domain.IsolatedBinding) (*ledgerView, error) {
	rows, err := c.QueryContext(ctx, attemptSelect+`WHERE (a.head = ? AND a.head_job = ? AND a.head_generation = ?) OR a.member_job_id = ?`,
		b.Head, b.HeadJob, b.HeadGeneration, b.MemberJobID)
	if err != nil {
		return nil, err
	}
	all, err := scanAttempts(rows)
	if err != nil {
		return nil, err
	}
	v := &ledgerView{}
	for i := range all {
		r := all[i]
		sameKey := r.b.Head == b.Head && r.b.HeadJob == b.HeadJob && r.b.HeadGeneration == b.HeadGeneration
		if sameKey && r.b.Attempt == b.Attempt {
			v.exact = &all[i]
		}
		if r.b.MemberJobID == b.MemberJobID {
			v.byID = &all[i]
		}
		if sameKey && r.b.Attempt != b.Attempt {
			v.others = append(v.others, r.stored())
			if r.status == domain.IsolatedAdmitted && r.state != domain.JobFailed.String() && r.state != domain.JobCancelled.String() {
				v.live = true
			}
		}
	}
	return v, nil
}

func insertAttempt(ctx context.Context, c *sql.Conn, b domain.IsolatedBinding, st domain.IsolatedAttemptStatus) error {
	iso, _ := json.Marshal(b.Isolation)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var fenced any
	if st == domain.IsolatedFencedNeverAdmitted {
		fenced = now
	}
	_, err := c.ExecContext(ctx, `INSERT INTO isolated_placement_attempts (head, head_job, head_generation, attempt, member,
	  member_job_id, job_digest, isolation_json, status, created_at, fenced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		b.Head, b.HeadJob, b.HeadGeneration, b.Attempt, b.Member, b.MemberJobID, b.JobDigest, string(iso), st, now, fenced)
	return err
}

// legacyHas reports whether legacy jobs hold id (cross-table uniqueness / downgrade collisions).
func legacyHas(ctx context.Context, c *sql.Conn, id string) (bool, error) {
	var n int
	err := c.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id = ?", id).Scan(&n)
	return n > 0, err
}

// AdmitIsolated is the member's admission under one BEGIN IMMEDIATE transaction: replay and
// conflict branches first (the stored record is echoed, never the request), then the live
// capability/capacity check (a refusal durably fences the attempt), then the admission.
func (s *Store) AdmitIsolated(ctx context.Context, b domain.IsolatedBinding, raw []byte, replaySafe bool, check domain.IsolatedAdmitCheck) (*domain.IsolatedAdmitResult, error) {
	var res *domain.IsolatedAdmitResult
	err := s.immediate(ctx, func(c *sql.Conn) error {
		v, err := readLedger(ctx, c, b)
		if err != nil {
			return err
		}
		res = &domain.IsolatedAdmitResult{OtherAttempts: v.others}
		if v.exact != nil || v.byID != nil {
			r := v.exact
			if r == nil {
				r = v.byID
			}
			st := r.stored()
			res.Attempt = &st
			switch {
			case !r.b.Equal(b):
				res.Outcome, res.Reason = domain.AdmitConflictMismatch, "a stored attempt differs from this binding"
				if r.b.Head != b.Head {
					res.Attempt = nil // never leak another head's attempt
				}
			case r.status == domain.IsolatedFencedNeverAdmitted:
				res.Outcome, res.Reason = domain.AdmitFenced, "this attempt was fenced and is never admitted"
			default:
				res.Outcome, res.Reason = domain.AdmitAlreadyAdmitted, "already admitted"
			}
			return nil
		}
		if v.live {
			res.Outcome, res.Reason = domain.AdmitConflictPriorAttempt, "another attempt of this head generation is live or completed"
			return nil
		}
		if dup, err := legacyHas(ctx, c, b.MemberJobID); err != nil {
			return err
		} else if dup {
			return domain.ErrIsolatedAmbiguous
		}
		q, err := quarantinedTx(ctx, c)
		if err != nil {
			return err
		}
		if q || check != nil {
			out, why := domain.AdmitRefusedCapability, "isolated work is quarantined on this machine (an isolated teardown failed)"
			if !q {
				out, why = check()
			}
			if out != "" {
				if err := insertAttempt(ctx, c, b, domain.IsolatedFencedNeverAdmitted); err != nil {
					return err
				}
				st := attemptRow{b: b, status: domain.IsolatedFencedNeverAdmitted}.stored()
				res.Outcome, res.Reason, res.Attempt = out, why, &st
				return nil
			}
		}
		if err := insertAttempt(ctx, c, b, domain.IsolatedAdmitted); err != nil {
			return err
		}
		iso, _ := json.Marshal(b.Isolation)
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := c.ExecContext(ctx, `INSERT INTO isolated_jobs (id, raw_job, job_digest, isolation_json, head_generation,
		  state, replay_safe, cluster_run_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			b.MemberJobID, raw, b.JobDigest, string(iso), b.HeadGeneration, domain.JobPending.String(), replaySafe,
			mustJSON(b), now, now); err != nil {
			return err
		}
		st := attemptRow{b: b, status: domain.IsolatedAdmitted, state: domain.JobPending.String(), cleanup: domain.CleanupUnknown, replay: replaySafe}.stored()
		res.Outcome, res.Reason, res.Attempt = domain.AdmitAdmitted, "admitted", &st
		return nil
	})
	return res, err
}

// ResolveOrFenceIsolated atomically resolves an attempt: an unknown attempt is durably fenced
// (a late admission of it is then refused FENCED forever); a known one is reported.
func (s *Store) ResolveOrFenceIsolated(ctx context.Context, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
	var res *domain.IsolatedResolveResult
	err := s.immediate(ctx, func(c *sql.Conn) error {
		v, err := readLedger(ctx, c, b)
		if err != nil {
			return err
		}
		res = &domain.IsolatedResolveResult{OtherAttempts: v.others}
		r := v.exact
		if r == nil && v.byID != nil {
			r = v.byID
		}
		if r == nil {
			if err := insertAttempt(ctx, c, b, domain.IsolatedFencedNeverAdmitted); err != nil {
				return err
			}
			st := attemptRow{b: b, status: domain.IsolatedFencedNeverAdmitted}.stored()
			res.Outcome, res.Attempt, res.Reason = domain.ResolveFencedNeverAdmitted, &st, "fenced: never admitted"
			return nil
		}
		st := r.stored()
		res.Attempt = &st
		switch {
		case !r.b.Equal(b):
			res.Outcome, res.Reason = domain.ResolveMismatch, "a stored attempt differs from this binding"
			if r.b.Head != b.Head {
				res.Attempt = nil // never leak another head's attempt
			}
		case r.status == domain.IsolatedFencedNeverAdmitted:
			res.Outcome = domain.ResolveFencedNeverAdmitted
		case r.state == domain.JobDone.String():
			res.Outcome = domain.ResolveAdmittedCompleted
		case domain.IsolatedStateTerminal(r.state):
			res.Outcome = domain.ResolveAdmittedTerminal
		default:
			res.Outcome = domain.ResolveAdmittedActive
		}
		return nil
	})
	return res, err
}

// CancelIsolated cancels only an attempt whose stored binding matches all 7 fields and the
// isolation requirement; any mismatch is answered MISMATCH with no side effect, and a completed
// result is preserved.
func (s *Store) CancelIsolated(ctx context.Context, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
	var res *domain.IsolatedCancelResult
	err := s.immediate(ctx, func(c *sql.Conn) error {
		v, err := readLedger(ctx, c, b)
		if err != nil {
			return err
		}
		res = &domain.IsolatedCancelResult{OtherAttempts: v.others}
		r := v.exact
		if r == nil && v.byID != nil {
			r = v.byID
		}
		if r == nil {
			// Cancelling an unknown attempt fences it, so a late admission can never start it.
			if err := insertAttempt(ctx, c, b, domain.IsolatedFencedNeverAdmitted); err != nil {
				return err
			}
			st := attemptRow{b: b, status: domain.IsolatedFencedNeverAdmitted}.stored()
			res.Outcome, res.Attempt = domain.CancelFencedNeverAdmitted, &st
			return nil
		}
		st := r.stored()
		res.Attempt = &st
		switch {
		case !r.b.Equal(b):
			res.Outcome, res.Reason = domain.CancelMismatch, "a stored attempt differs from this binding"
			if r.b.Head != b.Head {
				res.Attempt = nil // never leak another head's attempt
			}
		case r.status == domain.IsolatedFencedNeverAdmitted:
			res.Outcome = domain.CancelFencedNeverAdmitted
		case r.state == domain.JobDone.String():
			res.Outcome = domain.CancelAlreadyCompleted
		case domain.IsolatedStateTerminal(r.state):
			res.Outcome = domain.CancelAlreadyTerminal
		default:
			// A committed final success beats a late cancel: the job completes.
			var final int
			if err := c.QueryRowContext(ctx, `SELECT final_succeeded FROM isolated_jobs WHERE id = ?`,
				b.MemberJobID).Scan(&final); err != nil {
				return err
			}
			if final != 0 {
				res.Outcome = domain.CancelAlreadyCompleted
				return nil
			}
			if _, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET cancel_requested = 1, version = version + 1, updated_at = ?
			  WHERE id = ?`, time.Now().UTC().Format(time.RFC3339Nano), b.MemberJobID); err != nil {
				return err
			}
			res.Outcome = domain.CancelRequested
		}
		return nil
	})
	return res, err
}

// jobRecord reads the stored attempt of an isolated job.
func jobRecord(ctx context.Context, c *sql.Conn, id string) (domain.StoredIsolatedAttempt, error) {
	rows, err := c.QueryContext(ctx, attemptSelect+`WHERE a.member_job_id = ?`, id)
	if err != nil {
		return domain.StoredIsolatedAttempt{}, err
	}
	all, err := scanAttempts(rows)
	if err != nil {
		return domain.StoredIsolatedAttempt{}, err
	}
	if len(all) != 1 || !all[0].hasJob {
		return domain.StoredIsolatedAttempt{}, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	return all[0].stored(), nil
}

// notTerminal guards every write of an isolated job's outcome.
const notTerminal = ` AND state NOT IN ('done','failed','cancelled')`

func requireOneUpdate(r sql.Result, id string) error {
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("isolated job %s: %w", id, domain.ErrAlreadyFinished)
	}
	return nil
}

// RecordIsolatedEvidence stores an isolated job's isolation evidence, sink receipt and verified
// hypervisor, reported back in attempt records. They are validated against the job's binding
// first, and a finished job's are never overwritten.
func (s *Store) RecordIsolatedEvidence(ctx context.Context, id, evidence, sinkReceipt, verifiedHypervisor string) error {
	if evidence == "" {
		evidence = "[]"
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if domain.IsolatedStateTerminal(a.JobState) {
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrAlreadyFinished)
		}
		if a.JobState != domain.JobRunning.String() {
			return fmt.Errorf("isolated job %s is %s; execution evidence needs a job claimed at Gate 2 (running): %w",
				id, a.JobState, domain.ErrIsolatedInvalidTransition)
		}
		// A row the offline executor owns (a begun sandbox, a released workload or a committed
		// final success) is append-only: only AppendIsolatedEvidence and RecordIsolatedSinkReceipt
		// may change it. Existing evidence is never dropped or rewritten here either.
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if e.gen != "" || e.released || e.final {
			return fmt.Errorf("isolated job %s: executor-fenced row is append-only: %w", id, domain.ErrIsolatedEvidenceRewrite)
		}
		if prev := a.IsolationEvidence; prev != "" && prev != "[]" && prev != evidence {
			return fmt.Errorf("isolated job %s: existing evidence would be rewritten: %w", id, domain.ErrIsolatedEvidenceRewrite)
		}
		if a.SinkReceipt != "" && a.SinkReceipt != sinkReceipt {
			return fmt.Errorf("isolated job %s: existing receipt would be rewritten: %w", id, domain.ErrIsolatedEvidenceRewrite)
		}
		a.IsolationEvidence, a.SinkReceipt, a.VerifiedHypervisor = evidence, sinkReceipt, verifiedHypervisor
		if _, err := isowire.AttemptToWire(&a); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET isolation_evidence_json = ?, sink_receipt_json = ?,
		  verified_hypervisor = ?, version = version + 1, updated_at = ? WHERE id = ? AND state = 'running'`, evidence, sinkReceipt,
			verifiedHypervisor, time.Now().UTC().Format(time.RFC3339Nano), id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// PreExecuteIsolated is Gate 2 (see domain.IsolatedLedger): one BEGIN IMMEDIATE transaction
// reads the job joined to its admitted attempt, and every outcome is a conditional transition
// out of pending, so a cancelled job is never launched and only one caller ever claims it.
func (s *Store) PreExecuteIsolated(ctx context.Context, id string, available func(domain.IsolationReq) bool) error {
	var outcome error
	err := s.immediate(ctx, func(c *sql.Conn) error {
		var state, iso string
		var cancel int
		err := c.QueryRowContext(ctx, `SELECT j.state, j.isolation_json, j.cancel_requested FROM isolated_jobs j
		  JOIN isolated_placement_attempts a ON a.member_job_id = j.id WHERE j.id = ? AND a.status = ?`,
			id, string(domain.IsolatedAdmitted)).Scan(&state, &iso, &cancel)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("isolated job %s (admitted): %w", id, domain.ErrNotFound)
		}
		if err != nil {
			return err
		}
		if state != domain.JobPending.String() {
			return fmt.Errorf("isolated job %s is %s, not pending: %w", id, state, domain.ErrAlreadyFinished)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if cancel != 0 {
			a.JobState, a.ErrorCode, a.FailedPreExecution, a.CleanupStatus = domain.JobCancelled.String(), "", false, domain.CleanupVerified
			if _, err := isowire.AttemptToWire(&a); err != nil {
				return err
			}
			r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, failed_pre_execution = 0, cleanup_status = ?,
			  version = version + 1, updated_at = ? WHERE id = ? AND state = 'pending' AND cancel_requested = 1`,
				a.JobState, a.CleanupStatus, now, id)
			if err != nil {
				return err
			}
			outcome = domain.ErrIsolatedCancelled
			return requireOneUpdate(r, id)
		}
		var req domain.IsolationReq
		if err := json.Unmarshal([]byte(iso), &req); err != nil {
			return fmt.Errorf("isolated job %s: isolation: %w", id, err)
		}
		if err := domain.ValidateIsolationReq(req); err != nil {
			return fmt.Errorf("isolated job %s: %w", id, err)
		}
		q, err := quarantinedTx(ctx, c)
		if err != nil {
			return err
		}
		if q || !available(req) {
			a.JobState, a.ErrorCode = domain.JobFailed.String(), domain.CodeIsolationUnavailable
			a.FailedPreExecution, a.CleanupStatus = true, domain.CleanupVerified
			if _, err := isowire.AttemptToWire(&a); err != nil {
				return err
			}
			r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, error = ?, failed_pre_execution = 1, cleanup_status = ?,
			  version = version + 1, updated_at = ? WHERE id = ? AND state = 'pending' AND cancel_requested = 0`,
				a.JobState, a.ErrorCode, a.CleanupStatus, now, id)
			if err != nil {
				return err
			}
			outcome = domain.ErrIsolationUnavailable
			return requireOneUpdate(r, id)
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, version = version + 1, updated_at = ?
		  WHERE id = ? AND state = 'pending' AND cancel_requested = 0`, domain.JobRunning.String(), now, id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id) // the claim: exactly one row, or no launch permission
	})
	if err == nil && outcome != nil {
		return outcome
	}
	return err
}

// FinishIsolated records an isolated job's terminal state. The target must be a canonical
// terminal state reached from a legal predecessor, and the update is conditional on that
// predecessor, so a rejected transition leaves the row unchanged:
//   - done: only from running (claimed at Gate 2), never failed before execution, no error code;
//   - failed before execution: only from pending (once claimed, absence of evidence after a
//     crash is no proof the job never ran);
//   - failed otherwise, and cancelled (never failed before execution): from pending or running.
//
// The resulting record must be valid (a completion needs passed, bound evidence and a receipt)
// and a finished job is never overwritten.
func (s *Store) FinishIsolated(ctx context.Context, id, state, errorCode string, failedPre bool, cleanup string) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if domain.IsolatedStateTerminal(a.JobState) {
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrAlreadyFinished)
		}
		if err := isolatedFinishLegal(a.JobState, state, errorCode, failedPre); err != nil {
			return fmt.Errorf("isolated job %s: %w", id, err)
		}
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if e.final {
			// A committed final success only ever finishes done, with its verified receipt.
			if state != domain.JobDone.String() {
				return fmt.Errorf("isolated job %s: final success committed; only done is allowed, not %q: %w",
					id, state, domain.ErrIsolatedInvalidTransition)
			}
			if e.receipt == "" {
				return fmt.Errorf("isolated job %s: done needs the verified receipt of the committed output: %w",
					id, domain.ErrIsolatedInvalidTransition)
			}
			if !domain.ReceiptMatchesDigest(e.receipt, e.digest) {
				return fmt.Errorf("isolated job %s: recorded receipt does not match the committed output digest: %w",
					id, domain.ErrIsolatedInvalidTransition)
			}
		}
		from := a.JobState
		a.JobState, a.ErrorCode, a.FailedPreExecution, a.CleanupStatus = state, errorCode, failedPre, cleanup
		if _, err := isowire.AttemptToWire(&a); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, error = ?, failed_pre_execution = ?, cleanup_status = ?,
		  version = version + 1, updated_at = ? WHERE id = ? AND state = ?`, state, errorCode, failedPre, cleanup,
			time.Now().UTC().Format(time.RFC3339Nano), id, from)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// isolatedFinishLegal checks a FinishIsolated target against the job's current (non-terminal)
// state; see FinishIsolated.
func isolatedFinishLegal(from, to, errorCode string, failedPre bool) error {
	pending, running := domain.JobPending.String(), domain.JobRunning.String()
	bad := func(why string) error {
		return fmt.Errorf("%s -> %q (failed_pre_execution=%t): %s: %w", from, to, failedPre, why, domain.ErrIsolatedInvalidTransition)
	}
	switch to {
	case domain.JobDone.String():
		if from != running {
			return bad("done needs a job claimed at Gate 2 (running)")
		}
		if failedPre || errorCode != "" {
			return bad("done carries no pre-execution failure or error code")
		}
	case domain.JobFailed.String():
		if failedPre && from != pending {
			return bad("a failure before execution is only possible while unclaimed (pending)")
		}
		if from != pending && from != running {
			return bad("failed needs a pending or running job")
		}
	case domain.JobCancelled.String():
		if failedPre {
			return bad("a cancellation is not a failure before execution")
		}
		if from != pending && from != running {
			return bad("cancelled needs a pending or running job")
		}
	default:
		return bad("not a canonical terminal state (done, failed, cancelled)")
	}
	return nil
}

// IsolatedJobState looks an isolated job up; an id also present in legacy jobs (an older binary
// created it after a downgrade) fails closed with ErrIsolatedAmbiguous.
func (s *Store) IsolatedJobState(ctx context.Context, id string) (string, error) {
	var state string
	err := s.immediate(ctx, func(c *sql.Conn) error {
		err := c.QueryRowContext(ctx, "SELECT state FROM isolated_jobs WHERE id = ?", id).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
		}
		if err != nil {
			return err
		}
		if dup, err := legacyHas(ctx, c, id); err != nil {
			return err
		} else if dup {
			return domain.ErrIsolatedAmbiguous
		}
		return nil
	})
	return state, err
}

// LegacyIDIsAmbiguous reports whether a legacy job id is also held by the isolated tables; the
// legacy get/cancel/requeue/move paths fail closed (409) on it instead of touching either row.
func (s *Store) LegacyIDIsAmbiguous(ctx context.Context, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM isolated_jobs WHERE id = ?) +
	  (SELECT COUNT(*) FROM isolated_placement_attempts WHERE member_job_id = ?)`, id, id).Scan(&n)
	return n > 0, err
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
