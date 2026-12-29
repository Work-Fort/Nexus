package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// IsolatedJobSnapshot reads one isolated job and the evidence of every attempt of its head
// generation in a single read transaction.
func (s *Store) IsolatedJobSnapshot(ctx context.Context, id string) (*domain.IsolatedJobSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	snap := &domain.IsolatedJobSnapshot{ID: id}
	var iso string
	err = tx.QueryRowContext(ctx, `SELECT raw_job, isolation_json, state, error, cleanup_status,
	  sink_receipt_json, submitted_by FROM isolated_jobs WHERE id = ?`, id).
		Scan(&snap.Raw, &iso, &snap.State, &snap.Error, &snap.CleanupStatus, &snap.SinkReceipt, &snap.SubmittedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(iso), &snap.Isolation); err != nil {
		return nil, fmt.Errorf("isolated job %s: isolation: %w", id, err)
	}
	var legacy int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id = ?", id).Scan(&legacy); err != nil {
		return nil, err
	}
	if legacy > 0 {
		return nil, domain.ErrIsolatedAmbiguous
	}
	var head, headJob string
	var gen int64
	err = tx.QueryRowContext(ctx, `SELECT head, head_job, head_generation, attempt
	  FROM isolated_placement_attempts WHERE member_job_id = ?`, id).Scan(&head, &headJob, &gen, &snap.Attempt)
	if errors.Is(err, sql.ErrNoRows) {
		// no ledger row: still inspectable, with no attempt history to show
		return snap, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(j.isolation_evidence_json, '[]')
	  FROM isolated_placement_attempts a LEFT JOIN isolated_jobs j ON j.id = a.member_job_id
	  WHERE a.head = ? AND a.head_job = ? AND a.head_generation = ? ORDER BY a.attempt`, head, headJob, gen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ev string
		if err := rows.Scan(&ev); err != nil {
			return nil, err
		}
		snap.Evidence = append(snap.Evidence, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return snap, tx.Commit()
}
