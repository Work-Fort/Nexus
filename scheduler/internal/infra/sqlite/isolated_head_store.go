package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CreateIsolatedHeadJob stores a head's isolated job (raw job and its first intent) in isolated
// storage only, with the id unique across legacy and isolated tables in the same transaction.
// submittedBy is the canonical namespaced principal of the authenticated caller
// (service.CanonicalPrincipal), never anything from raw (its "owner" is a free-form label); it is
// written once here and never updated. Empty (unauthenticated or loopback) leaves the job
// readable by node:admin only.
func (s *Store) CreateIsolatedHeadJob(ctx context.Context, id string, raw []byte, iso domain.IsolationReq, in domain.IsolatedHeadIntent, submittedBy ...string) error {
	by := ""
	if len(submittedBy) > 0 {
		by = submittedBy[0]
	}
	if err := domain.ValidateIsolatedRawHeadJob(raw, iso); err != nil {
		return fmt.Errorf("create isolated job %s: %w", id, err)
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		if dup, err := legacyHas(ctx, c, id); err != nil {
			return err
		} else if dup {
			return fmt.Errorf("create isolated job %s: %w", id, domain.ErrAlreadyExists)
		}
		var n int
		if err := c.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM isolated_jobs WHERE id = ?) +
		  (SELECT COUNT(*) FROM isolated_placement_attempts WHERE member_job_id = ?)`, id, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("create isolated job %s: %w", id, domain.ErrAlreadyExists)
		}
		isoJSON, _ := json.Marshal(iso)
		now := time.Now().UTC().Format(time.RFC3339Nano)
		_, err := c.ExecContext(ctx, `INSERT INTO isolated_jobs (id, raw_job, job_digest, isolation_json, head_generation, version,
		  state, replay_safe, cluster_run_json, submitted_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, raw, domain.JobDigest(raw), string(isoJSON), in.HeadGeneration, in.Version, domain.JobPending.String(),
			in.ReplaySafe, mustJSON(in), by, now, now)
		return err
	})
}

// IsolatedHeadIntent reads a head job's intent.
func (s *Store) IsolatedHeadIntent(ctx context.Context, id string) (domain.IsolatedHeadIntent, error) {
	var in domain.IsolatedHeadIntent
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT cluster_run_json FROM isolated_jobs WHERE id = ?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return in, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return in, err
	}
	if raw == "" {
		return in, fmt.Errorf("isolated job %s: %w", id, domain.ErrIsolatedNotHeadJob)
	}
	return in, json.Unmarshal([]byte(raw), &in)
}

// CASIsolatedHeadIntent persists next only when the stored intent still has basedOn's
// generation and version (WHERE id = ? AND head_generation = ? AND version = ?); the caller
// sends nothing over the network unless this succeeds. The history entries are written in the
// same transaction, so the intent and the generation history never disagree: either both the
// CAS and every entry land, or none does.
func (s *Store) CASIsolatedHeadIntent(ctx context.Context, id string, basedOn, next domain.IsolatedHeadIntent, entries ...domain.IsolatedHistoryEntry) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET cluster_run_json = ?, head_generation = ?, version = ?, replay_safe = ?,
		  cancel_requested = ?, updated_at = ? WHERE id = ? AND head_generation = ? AND version = ?`,
			mustJSON(next), next.HeadGeneration, next.Version, next.ReplaySafe, next.CancelRequested,
			time.Now().UTC().Format(time.RFC3339Nano), id, basedOn.HeadGeneration, basedOn.Version)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return domain.ErrIsolatedCASConflict
		}
		if next.HeadGeneration > basedOn.HeadGeneration {
			// A requeue reopens the job under the same id; its next end makes job.finished due again.
			if _, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, error = '', cleanup_status = ? WHERE id = ?`,
				domain.JobPending.String(), domain.CleanupUnknown, id); err != nil {
				return err
			}
		}
		for _, e := range entries {
			if e.Binding.HeadJob != id {
				return fmt.Errorf("isolated head %s: history entry for %s: %w", id, e.Binding.HeadJob, domain.ErrIsolatedCASConflict)
			}
			if err := recordHistory(ctx, c, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// IsolatedHeadJob reads the persisted head job: its verbatim raw job and isolation requirement,
// failing closed when the stored digest does not match the stored bytes or the isolation does
// not decode. The head dispatches only these bytes (rewritten to the member job id).
func (s *Store) IsolatedHeadJob(ctx context.Context, id string) ([]byte, domain.IsolationReq, error) {
	var raw []byte
	var digest, isoJSON string
	var iso domain.IsolationReq
	err := s.db.QueryRowContext(ctx, "SELECT raw_job, job_digest, isolation_json FROM isolated_jobs WHERE id = ?", id).Scan(&raw, &digest, &isoJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, iso, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return nil, iso, err
	}
	if domain.JobDigest(raw) != digest {
		return nil, iso, fmt.Errorf("isolated job %s: stored digest does not match the stored raw job", id)
	}
	dec := json.NewDecoder(strings.NewReader(isoJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&iso); err != nil {
		return nil, iso, fmt.Errorf("isolated job %s: corrupt stored isolation: %w", id, err)
	}
	return raw, iso, nil
}
