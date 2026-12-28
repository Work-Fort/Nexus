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

var _ domain.IsolatedExecutor = (*Store)(nil)

type execState struct {
	state, gen, releasedGen string
	cancel, released, final bool
	digest, receipt         string
}

func readExec(ctx context.Context, c *sql.Conn, id string) (execState, error) {
	var e execState
	err := c.QueryRowContext(ctx, `SELECT state, sandbox_generation, released_generation, cancel_requested,
	  workload_released, final_succeeded, output_digest, sink_receipt_json FROM isolated_jobs WHERE id = ?`, id).
		Scan(&e.state, &e.gen, &e.releasedGen, &e.cancel, &e.released, &e.final, &e.digest, &e.receipt)
	if errors.Is(err, sql.ErrNoRows) {
		return e, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	return e, err
}

func (e execState) requireRunning(id string) error {
	if domain.IsolatedStateTerminal(e.state) {
		return fmt.Errorf("isolated job %s: %w", id, domain.ErrAlreadyFinished)
	}
	if e.state != domain.JobRunning.String() {
		return fmt.Errorf("isolated job %s is %s; needs a job claimed at Gate 2 (running): %w",
			id, e.state, domain.ErrIsolatedInvalidTransition)
	}
	return nil
}

// quarantinedTx reports, inside the caller's transaction, whether any isolated job has a failed
// cleanup. It is checked inside every serialized transition that may admit, claim, begin or
// release isolated work, independently of any policy callback the caller supplies.
func quarantinedTx(ctx context.Context, c *sql.Conn) (bool, error) {
	var n int
	err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM isolated_jobs WHERE cleanup_status = 'failed'`).Scan(&n)
	return n > 0, err
}

func refuseIfQuarantined(ctx context.Context, c *sql.Conn, id string) error {
	q, err := quarantinedTx(ctx, c)
	if err != nil {
		return err
	}
	if q {
		return fmt.Errorf("isolated job %s: isolated work is quarantined on this node: %w", id, domain.ErrIsolatedFenceRefused)
	}
	return nil
}

func nowStamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// IsolatedAdmittedIsolation returns the isolation the job was admitted with.
func (s *Store) IsolatedAdmittedIsolation(ctx context.Context, id string) (domain.IsolationReq, error) {
	c, err := s.db.Conn(ctx)
	if err != nil {
		return domain.IsolationReq{}, err
	}
	defer func() { _ = c.Close() }()
	a, err := jobRecord(ctx, c, id)
	if err != nil {
		return domain.IsolationReq{}, err
	}
	return a.Binding.Isolation, nil
}

// BeginIsolatedSandbox persists a step's sandbox generation on the claimed job before any OS or
// containerd resource is allocated for the step. A generation is never reused, in this job or
// any other: every begun generation is recorded in isolated_sandbox_generations.
func (s *Store) BeginIsolatedSandbox(ctx context.Context, id, gen string) error {
	if !domain.ValidSandboxGeneration(gen) {
		return fmt.Errorf("isolated job %s: sandbox generation %q: %w", id, gen, domain.ErrIsolatedInvalidTransition)
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if err := e.requireRunning(id); err != nil {
			return err
		}
		if e.cancel {
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrIsolatedCancelled)
		}
		if e.final {
			return fmt.Errorf("isolated job %s: final success already committed: %w", id, domain.ErrIsolatedInvalidTransition)
		}
		if err := refuseIfQuarantined(ctx, c, id); err != nil {
			return err
		}
		if e.gen == "" {
			// First executor step: never adopt evidence or a receipt a legacy writer left.
			a, err := jobRecord(ctx, c, id)
			if err != nil {
				return err
			}
			if a.SinkReceipt != "" || e.receipt != "" {
				return fmt.Errorf("isolated job %s: a receipt is already recorded: %w", id, domain.ErrIsolatedInvalidTransition)
			}
			if a.IsolationEvidence != "" && a.IsolationEvidence != "[]" {
				return fmt.Errorf("isolated job %s: legacy evidence is already recorded: %w", id, domain.ErrIsolatedEvidenceRewrite)
			}
		}
		if e.gen == gen || e.releasedGen == gen {
			return fmt.Errorf("isolated job %s: sandbox generation %q reused: %w", id, gen, domain.ErrIsolatedInvalidTransition)
		}
		var used int
		if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM isolated_sandbox_generations WHERE sandbox_generation = ?`,
			gen).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return fmt.Errorf("isolated job %s: sandbox generation %q already used: %w", id, gen, domain.ErrIsolatedInvalidTransition)
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO isolated_sandbox_generations (sandbox_generation, member_job_id, created_at)
		  VALUES (?, ?, ?)`, gen, id, nowStamp()); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET sandbox_generation = ?, version = version + 1, updated_at = ?
		  WHERE id = ? AND state = 'running' AND cancel_requested = 0 AND final_succeeded = 0`, gen, nowStamp(), id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// AppendIsolatedEvidence appends one step's observed evidence (a JSON object, or an array of
// them) to the job's evidence. Earlier evidence is never dropped or changed, and the receipt
// already recorded is kept.
func (s *Store) AppendIsolatedEvidence(ctx context.Context, id, entry, verifiedHypervisor string) error {
	add, err := evidenceEntries(entry)
	if err != nil || len(add) == 0 {
		return fmt.Errorf("isolated job %s: evidence entry: %w", id, errors.Join(err, domain.ErrIsolatedEvidenceRewrite))
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if err := e.requireRunning(id); err != nil {
			return err
		}
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		prev, err := evidenceEntries(a.IsolationEvidence)
		if err != nil {
			return err
		}
		if a.VerifiedHypervisor != "" && verifiedHypervisor != a.VerifiedHypervisor {
			return fmt.Errorf("isolated job %s: verified hypervisor changed %q -> %q: %w", id,
				a.VerifiedHypervisor, verifiedHypervisor, domain.ErrIsolatedEvidenceRewrite)
		}
		all, _ := json.Marshal(append(prev, add...))
		a.IsolationEvidence, a.VerifiedHypervisor = string(all), verifiedHypervisor
		if _, err := isowire.AttemptToWire(&a); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET isolation_evidence_json = ?, verified_hypervisor = ?,
		  version = version + 1, updated_at = ? WHERE id = ? AND state = 'running'`, string(all), verifiedHypervisor, nowStamp(), id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

func evidenceEntries(s string) ([]json.RawMessage, error) {
	if s == "" || s == "[]" {
		return nil, nil
	}
	var out []json.RawMessage
	if len(s) > 0 && s[0] == '[' {
		err := json.Unmarshal([]byte(s), &out)
		return out, err
	}
	var one json.RawMessage
	if err := json.Unmarshal([]byte(s), &one); err != nil {
		return nil, err
	}
	return []json.RawMessage{one}, nil
}

// ReleaseIsolatedWorkload is the durable CAS release fence: it commits workload_released=1 for
// the step's sandbox generation only while the job is still claimed (running), the generation
// matches, no cancel was requested, no final success was committed and the live policy allows
// it. Any other outcome refuses, and the workload must not be released. Once this commits, the
// attempt may have run (failed_pre_execution=false) even if the release token never arrived.
func (s *Store) ReleaseIsolatedWorkload(ctx context.Context, id, gen string, policyAllows func() bool) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if err := e.requireRunning(id); err != nil {
			return err
		}
		switch {
		case e.cancel:
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrIsolatedCancelled)
		case gen == "" || e.gen != gen:
			return fmt.Errorf("isolated job %s: generation %q is not the live sandbox %q: %w", id, gen, e.gen, domain.ErrIsolatedFenceRefused)
		case e.releasedGen == gen:
			return fmt.Errorf("isolated job %s: generation %q already released: %w", id, gen, domain.ErrIsolatedFenceRefused)
		case e.final:
			return fmt.Errorf("isolated job %s: final success already committed: %w", id, domain.ErrIsolatedFenceRefused)
		case policyAllows == nil || !policyAllows():
			return fmt.Errorf("isolated job %s: live policy: %w", id, domain.ErrIsolatedFenceRefused)
		}
		if err := refuseIfQuarantined(ctx, c, id); err != nil {
			return err
		}
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if !domain.EvidencePassedForGeneration(a.IsolationEvidence, gen) {
			return fmt.Errorf("isolated job %s: no persisted PASSED evidence for generation %q: %w", id, gen,
				domain.ErrIsolatedFenceRefused)
		}
		if err := checkReleaseChannel(ctx, c, a, id, gen); err != nil {
			return fmt.Errorf("isolated job %s: channel: %w: %w", id, domain.ErrIsolatedFenceRefused, err)
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET workload_released = 1, released_generation = ?,
		  version = version + 1, updated_at = ? WHERE id = ? AND state = 'running' AND cancel_requested = 0
		  AND sandbox_generation = ? AND final_succeeded = 0`, gen, nowStamp(), id, gen)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// CommitIsolatedFinalSuccess records the durable final success intent (a stable sink key and the
// expected output digest) before outputs are uploaded. It needs the final step's own generation
// to be the live, released sandbox (an earlier released generation followed by an unreleased one
// is refused), persisted PASSED evidence for it, and no earlier cancel; once committed, a late
// cancel or a restart no longer fails the job. workload_released stays the historical "may have
// run" bit and is never cleared.
func (s *Store) CommitIsolatedFinalSuccess(ctx context.Context, id, gen, sinkKey, digest string) error {
	if sinkKey == "" || !domain.ValidSHA256Hex(digest) || !domain.ValidSandboxGeneration(gen) {
		return fmt.Errorf("isolated job %s: final success needs a sandbox generation, a sink key and a lowercase hex SHA-256 digest: %w",
			id, domain.ErrIsolatedInvalidTransition)
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if err := e.requireRunning(id); err != nil {
			return err
		}
		switch {
		case e.final:
			return fmt.Errorf("isolated job %s: final success already committed: %w", id, domain.ErrIsolatedInvalidTransition)
		case e.receipt != "":
			return fmt.Errorf("isolated job %s: a receipt is already recorded: %w", id, domain.ErrIsolatedInvalidTransition)
		case e.cancel:
			return fmt.Errorf("isolated job %s: %w", id, domain.ErrIsolatedCancelled)
		case !e.released:
			return fmt.Errorf("isolated job %s: no workload was released: %w", id, domain.ErrIsolatedInvalidTransition)
		case e.gen != gen || e.releasedGen != gen:
			return fmt.Errorf("isolated job %s: generation %q is not the live released sandbox (live %q, released %q): %w",
				id, gen, e.gen, e.releasedGen, domain.ErrIsolatedInvalidTransition)
		}
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if !domain.EvidencePassedForGeneration(a.IsolationEvidence, gen) {
			return fmt.Errorf("isolated job %s: no persisted PASSED evidence for generation %q: %w", id, gen,
				domain.ErrIsolatedInvalidTransition)
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET final_succeeded = 1, sink_key = ?, output_digest = ?,
		  version = version + 1, updated_at = ? WHERE id = ? AND state = 'running' AND cancel_requested = 0
		  AND final_succeeded = 0 AND workload_released = 1 AND sandbox_generation = ? AND released_generation = ?`,
			sinkKey, digest, nowStamp(), id, gen, gen)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// RecordIsolatedSinkReceipt stores the verified output receipt of a committed final success,
// keeping every step's evidence. The receipt's digest must match the committed digest.
func (s *Store) RecordIsolatedSinkReceipt(ctx context.Context, id, receipt string) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, id)
		if err != nil {
			return err
		}
		if err := e.requireRunning(id); err != nil {
			return err
		}
		if !e.final {
			return fmt.Errorf("isolated job %s: a receipt needs a committed final success: %w", id, domain.ErrIsolatedInvalidTransition)
		}
		if e.receipt != "" {
			if e.receipt == receipt {
				return nil // idempotent: the same verified receipt is already recorded
			}
			return fmt.Errorf("isolated job %s: a different receipt is already recorded: %w", id, domain.ErrIsolatedInvalidTransition)
		}
		digest := e.digest
		var rc struct {
			Digest string `json:"digest"`
		}
		if err := json.Unmarshal([]byte(receipt), &rc); err != nil || rc.Digest != digest {
			return fmt.Errorf("isolated job %s: receipt digest %q does not match committed %q: %w", id, rc.Digest, digest,
				errors.Join(err, domain.ErrIsolatedInvalidTransition))
		}
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		a.SinkReceipt = receipt
		if _, err := isowire.AttemptToWire(&a); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET sink_receipt_json = ?, version = version + 1, updated_at = ?
		  WHERE id = ? AND state = 'running'`, receipt, nowStamp(), id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// MarkIsolatedCleanupVerified is the only update of a finished isolated job: it moves
// cleanup_status from failed to verified once the independent teardown verifier passed. It is
// monotonic and never changes the terminal state, error, evidence or receipt.
func (s *Store) MarkIsolatedCleanupVerified(ctx context.Context, id string) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		a, err := jobRecord(ctx, c, id)
		if err != nil {
			return err
		}
		if !domain.IsolatedStateTerminal(a.JobState) || a.CleanupStatus != domain.CleanupFailed {
			return fmt.Errorf("isolated job %s (%s, cleanup %s): only a finished job's failed cleanup can be verified: %w",
				id, a.JobState, a.CleanupStatus, domain.ErrIsolatedInvalidTransition)
		}
		a.CleanupStatus = domain.CleanupVerified
		if _, err := isowire.AttemptToWire(&a); err != nil {
			return err
		}
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET cleanup_status = 'verified', version = version + 1,
		  updated_at = ? WHERE id = ? AND cleanup_status = 'failed' AND state IN ('done','failed','cancelled')`, nowStamp(), id)
		if err != nil {
			return err
		}
		return requireOneUpdate(r, id)
	})
}

// IsolatedQuarantined reports whether any isolated job, finished or not, has a failed cleanup;
// while it does, the node neither admits, starts nor advertises isolated work.
func (s *Store) IsolatedQuarantined(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM isolated_jobs WHERE cleanup_status = 'failed'`).Scan(&n)
	return n > 0, err
}

// IsolatedRowsToReconcile lists the isolated jobs startup reconciliation must handle: every
// running job and every job whose cleanup failed.
func (s *Store) IsolatedRowsToReconcile(ctx context.Context) ([]domain.IsolatedExecRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, state, cleanup_status, sandbox_generation, workload_released,
	  final_succeeded, sink_key, output_digest, sink_receipt_json,
	  COALESCE(isolation_evidence_json, '') NOT IN ('', '[]')
	  FROM isolated_jobs WHERE state = 'running' OR cleanup_status = 'failed' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.IsolatedExecRow
	for rows.Next() {
		var r domain.IsolatedExecRow
		if err := rows.Scan(&r.ID, &r.State, &r.CleanupStatus, &r.SandboxGeneration, &r.WorkloadReleased,
			&r.FinalSucceeded, &r.SinkKey, &r.OutputDigest, &r.SinkReceipt, &r.HasEvidence); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IsolatedStagedKeepSet lists the (member job, generation) pairs of running jobs with a committed
// final success: only their staged output archives are kept.
func (s *Store) IsolatedStagedKeepSet(ctx context.Context) (map[domain.IsolatedStagedKey]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, sandbox_generation FROM isolated_jobs
	  WHERE state = 'running' AND final_succeeded = 1`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[domain.IsolatedStagedKey]bool{}
	for rows.Next() {
		var k domain.IsolatedStagedKey
		if err := rows.Scan(&k.MemberJobID, &k.SandboxGeneration); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

// IsolatedNetNSKeepSet lists the sandbox generations of running jobs and of jobs whose cleanup
// failed: only their durable child namespace state is kept.
func (s *Store) IsolatedNetNSKeepSet(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT sandbox_generation FROM isolated_jobs
	  WHERE (state = 'running' OR cleanup_status = 'failed') AND sandbox_generation != ''`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out[g] = true
	}
	return out, rows.Err()
}
