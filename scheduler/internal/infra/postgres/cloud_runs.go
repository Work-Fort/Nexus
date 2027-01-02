// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CheckLeader implements domain.CloudStepStore.
func (s *Store) CheckLeader(ctx context.Context) error {
	return s.fenced(ctx, func(*sql.Tx, int64) error { return nil })
}

// StartStepRun implements domain.CloudStepRunStore.
func (s *Store) StartStepRun(ctx context.Context, jobID, step, unit string) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		now := time.Now().UnixMilli()
		res, err := tx.ExecContext(ctx, `UPDATE cloud_step_runs SET status = '', leadership_epoch = $4, updated_ms = $5
			WHERE job_id = $1 AND step = $2 AND unit = $3`, jobID, step, unit, epoch, now)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cloud_step_runs (job_id, step, unit, leadership_epoch, started_ms, updated_ms)
			VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT (job_id, step) DO UPDATE
			SET unit = excluded.unit, status = '', leadership_epoch = excluded.leadership_epoch, started_ms = excluded.started_ms, updated_ms = excluded.updated_ms`,
			jobID, step, unit, epoch, now); err != nil {
			return noJob(err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE cloud_step_logs SET cursor = '', read_bytes = 0, in_step = false, ended = false, in_trailing = false,
			saw_marker = false, partial = '', leadership_epoch = $3, updated_ms = $4 WHERE job_id = $1 AND step = $2`, jobID, step, epoch, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("start step %s/%s: %w", jobID, step, err)
	}
	return nil
}

// EndStepRun implements domain.CloudStepRunStore.
func (s *Store) EndStepRun(ctx context.Context, jobID, step, unit string, status []byte) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		res, err := tx.ExecContext(ctx, `UPDATE cloud_step_runs SET status = CASE WHEN status = '' THEN $4 ELSE status END,
			leadership_epoch = $5, updated_ms = $6 WHERE job_id = $1 AND step = $2 AND unit = $3`,
			jobID, step, unit, cleanText(string(status)), epoch, time.Now().UnixMilli())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return domain.ErrNotFound
	})
	if err != nil {
		return fmt.Errorf("end step %s/%s: %w", jobID, step, err)
	}
	return nil
}

// StepRun implements domain.CloudStepRunStore.
func (s *Store) StepRun(ctx context.Context, jobID, step string) (domain.CloudStepRun, error) {
	var r domain.CloudStepRun
	var started int64
	err := s.db.QueryRowContext(ctx, "SELECT unit, started_ms, status FROM cloud_step_runs WHERE job_id = $1 AND step = $2", jobID, step).
		Scan(&r.Unit, &started, &r.Status)
	if errors.Is(err, sql.ErrNoRows) {
		err = domain.ErrNotFound
	}
	if err != nil {
		return domain.CloudStepRun{}, fmt.Errorf("step %s/%s: %w", jobID, step, err)
	}
	r.StartedAt = time.UnixMilli(started).UTC()
	return r, nil
}

// StepLogs implements domain.StepLogStore.
func (s *Store) StepLogs(ctx context.Context, jobID string) ([]domain.StepLogInfo, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT step, bytes, updated_ms FROM cloud_step_logs WHERE job_id = $1 ORDER BY step", jobID)
	if err != nil {
		return nil, fmt.Errorf("logs of %s: %w", jobID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.StepLogInfo
	for rows.Next() {
		var l domain.StepLogInfo
		var updated int64
		if err := rows.Scan(&l.Step, &l.Bytes, &updated); err != nil {
			return nil, fmt.Errorf("logs of %s: %w", jobID, err)
		}
		l.UpdatedAt = time.UnixMilli(updated).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// StepLogBacklog implements domain.StepLogStore.
func (s *Store) StepLogBacklog(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(bytes - segment_end), 0)::bigint FROM cloud_step_logs WHERE bytes > segment_end").Scan(&n); err != nil {
		return 0, fmt.Errorf("backlog of the step logs: %w", err)
	}
	return n, nil
}

// PendingStepLogs implements domain.StepLogStore.
func (s *Store) PendingStepLogs(ctx context.Context, idle time.Duration, limit int) ([]domain.StepLogRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT job_id, step, bytes - segment_end FROM cloud_step_logs
		WHERE bytes > segment_end AND updated_ms <= $1 ORDER BY updated_ms, job_id, step LIMIT $2`, time.Now().Add(-idle).UnixMilli(), limit)
	if err != nil {
		return nil, fmt.Errorf("pending step logs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.StepLogRef
	for rows.Next() {
		var r domain.StepLogRef
		if err := rows.Scan(&r.JobID, &r.Step, &r.Backlog); err != nil {
			return nil, fmt.Errorf("pending step logs: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RemoveStepObjects implements domain.StepObjectStore.
func (s *Store) RemoveStepObjects(ctx context.Context, jobID, kind string) error {
	err := s.fenced(ctx, func(tx *sql.Tx, _ int64) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM cloud_step_objects WHERE job_id = $1 AND kind = $2", jobID, kind)
		return err
	})
	if err != nil {
		return fmt.Errorf("forget objects of %s: %w", jobID, err)
	}
	return nil
}
