// SPDX-License-Identifier: Apache-2.0
package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func msOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMilli()
}

func timeOfMS(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

// SaveExecution inserts the attempt or updates how it went on. The columns that identify it
// are only written once, and an attempt that ended never changes again.
func (s *Store) SaveExecution(ctx context.Context, a *domain.ExecutionAttempt) error {
	phases := a.Phases
	if phases == nil {
		phases = []domain.ExecutionPhase{}
	}
	ph, err := json.Marshal(phases)
	if err != nil {
		return fmt.Errorf("save execution %s: %w", a.ID, err)
	}
	var mem, vcpus, classes any
	if a.MemoryMiB != nil {
		mem = *a.MemoryMiB
	}
	if a.VCPUs != nil {
		vcpus = *a.VCPUs
	}
	if a.DeviceClasses != nil {
		b, err := json.Marshal(append([]string{}, *a.DeviceClasses...))
		if err != nil {
			return fmt.Errorf("save execution %s: %w", a.ID, err)
		}
		classes = string(b)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO execution_attempts (attempt_id, job_id, attempt, retry_of, role, head_job_id, member,
		member_job_id, node_id, state, started_ms, finished_ms, evidence, evidence_reason, memory_mib, vcpus, device_classes, phases)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(attempt_id) DO UPDATE SET state = excluded.state, finished_ms = excluded.finished_ms, evidence = excluded.evidence,
		evidence_reason = excluded.evidence_reason, phases = excluded.phases
		WHERE execution_attempts.state = ?`,
		a.ID, a.JobID, a.Attempt, a.RetryOf, string(a.Role), a.HeadJobID, a.Member, a.MemberJobID, a.NodeID, string(a.State),
		msOrNil(a.StartedAt), msOrNil(a.FinishedAt), string(a.Evidence), a.Reason, mem, vcpus, classes, string(ph),
		string(domain.ExecutionRunning)); err != nil {
		return fmt.Errorf("save execution %s: %w", a.ID, err)
	}
	return nil
}

// ListExecutions lists a job's attempts, oldest first.
func (s *Store) ListExecutions(ctx context.Context, jobID string) ([]*domain.ExecutionAttempt, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT attempt_id, job_id, attempt, retry_of, role, head_job_id, member, member_job_id, node_id,
		state, started_ms, finished_ms, evidence, evidence_reason, memory_mib, vcpus, device_classes, phases
		FROM execution_attempts WHERE job_id = ? ORDER BY seq`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list executions of %s: %w", jobID, err)
	}
	defer rows.Close()
	var out []*domain.ExecutionAttempt
	for rows.Next() {
		var a domain.ExecutionAttempt
		var started, finished sql.NullInt64
		var mem sql.NullInt32
		var vcpus sql.NullFloat64
		var classes sql.NullString
		var phases string
		if err := rows.Scan(&a.ID, &a.JobID, &a.Attempt, &a.RetryOf, &a.Role, &a.HeadJobID, &a.Member, &a.MemberJobID, &a.NodeID,
			&a.State, &started, &finished, &a.Evidence, &a.Reason, &mem, &vcpus, &classes, &phases); err != nil {
			return nil, fmt.Errorf("list executions of %s: %w", jobID, err)
		}
		a.StartedAt, a.FinishedAt = timeOfMS(started), timeOfMS(finished)
		if mem.Valid {
			a.MemoryMiB = &mem.Int32
		}
		if vcpus.Valid {
			a.VCPUs = &vcpus.Float64
		}
		if classes.Valid {
			list := []string{}
			if err := json.Unmarshal([]byte(classes.String), &list); err != nil {
				return nil, fmt.Errorf("execution %s: device classes: %w", a.ID, err)
			}
			a.DeviceClasses = &list
		}
		if err := json.Unmarshal([]byte(phases), &a.Phases); err != nil {
			return nil, fmt.Errorf("execution %s: phases: %w", a.ID, err)
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}
