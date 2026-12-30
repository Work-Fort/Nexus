// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.IsolatedLoopStore = (*Store)(nil)

// headRow selects a head's own isolated jobs: no attempt of this node's ledger holds the id.
const headRow = ` AND NOT EXISTS (SELECT 1 FROM isolated_placement_attempts a WHERE a.member_job_id = isolated_jobs.id)`

// IsolatedPendingMemberJobs implements domain.IsolatedLoopStore.
func (s *Store) IsolatedPendingMemberJobs(ctx context.Context) ([]domain.IsolatedPendingJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT j.id, a.attempt FROM isolated_jobs j
	  JOIN isolated_placement_attempts a ON a.member_job_id = j.id
	  WHERE j.state = 'pending' AND a.status = ? ORDER BY j.created_at, j.id`, string(domain.IsolatedAdmitted))
	if err != nil {
		return nil, fmt.Errorf("pending isolated jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.IsolatedPendingJob
	for rows.Next() {
		var j domain.IsolatedPendingJob
		if err := rows.Scan(&j.ID, &j.Attempt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// IsolatedOpenHeadJobs implements domain.IsolatedLoopStore.
func (s *Store) IsolatedOpenHeadJobs(ctx context.Context) ([]domain.IsolatedOpenHeadJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, updated_at FROM isolated_jobs WHERE 1 = 1`+notTerminal+headRow+
		` ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("open isolated head jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.IsolatedOpenHeadJob
	for rows.Next() {
		var j domain.IsolatedOpenHeadJob
		var at string
		if err := rows.Scan(&j.ID, &at); err != nil {
			return nil, err
		}
		if j.ChangedAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, fmt.Errorf("isolated job %s: updated_at: %w", j.ID, err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// FinishIsolatedHeadJob implements domain.IsolatedLoopStore. The row's cleanup_status stays
// unknown: a member's failed cleanup quarantines that member, never the head.
func (s *Store) FinishIsolatedHeadJob(ctx context.Context, id string, basedOn domain.IsolatedHeadIntent, state, code string) error {
	if !domain.IsolatedStateTerminal(state) {
		return fmt.Errorf("isolated head job %s -> %q: %w", id, state, domain.ErrIsolatedInvalidTransition)
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		r, err := c.ExecContext(ctx, `UPDATE isolated_jobs SET state = ?, error = ?, finish_event_due = 1, finish_event_queued = 0,
		  updated_at = ? WHERE id = ? AND head_generation = ? AND version = ?`+notTerminal+headRow,
			state, code, nowStamp(), id, basedOn.HeadGeneration, basedOn.Version)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n == 1 {
			return err
		}
		var cur string
		if err := c.QueryRowContext(ctx, "SELECT state FROM isolated_jobs WHERE id = ?", id).Scan(&cur); err != nil {
			return fmt.Errorf("isolated head job %s: %w", id, err)
		}
		if domain.IsolatedStateTerminal(cur) {
			return fmt.Errorf("isolated head job %s: %w", id, domain.ErrAlreadyFinished)
		}
		return domain.ErrIsolatedCASConflict
	})
}

// IsolatedHeadJobsOwingFinished implements domain.IsolatedLoopStore.
func (s *Store) IsolatedHeadJobsOwingFinished(ctx context.Context) ([]domain.IsolatedFinishedHeadJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, head_generation, state, raw_job, updated_at FROM isolated_jobs
	  WHERE finish_event_due = 1 AND finish_event_queued = 0 AND state IN ('done','failed','cancelled') ORDER BY updated_at, id`)
	if err != nil {
		return nil, fmt.Errorf("isolated head jobs owing job.finished: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.IsolatedFinishedHeadJob
	for rows.Next() {
		var j domain.IsolatedFinishedHeadJob
		var at string
		if err := rows.Scan(&j.ID, &j.Generation, &j.State, &j.Raw, &at); err != nil {
			return nil, err
		}
		if j.FinishedAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, fmt.Errorf("isolated job %s: updated_at: %w", j.ID, err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// MarkIsolatedFinishedQueued implements domain.IsolatedLoopStore.
func (s *Store) MarkIsolatedFinishedQueued(ctx context.Context, id string, generation uint64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE isolated_jobs SET finish_event_queued = 1
	  WHERE id = ? AND head_generation = ? AND finish_event_due = 1`, id, generation)
	if err != nil {
		return fmt.Errorf("mark job.finished of isolated job %s: %w", id, err)
	}
	return nil
}
