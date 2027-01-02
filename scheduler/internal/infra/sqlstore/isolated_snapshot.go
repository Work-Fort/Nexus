package sqlstore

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
	snap := &domain.IsolatedJobSnapshot{ID: id}
	if err := s.db.snapshot(ctx, func(c Querier) error { return readSnapshot(ctx, c, snap) }); err != nil {
		return nil, err
	}
	return snap, nil
}

// readSnapshot fills snap, which has only its id, inside the caller's read transaction.
func readSnapshot(ctx context.Context, tx Querier, snap *domain.IsolatedJobSnapshot) error {
	id := snap.ID
	var iso string
	err := tx.QueryRowContext(ctx, `SELECT raw_job, isolation_json, state, error, cleanup_status,
	  sink_receipt_json, submitted_by FROM isolated_jobs WHERE id = ?`, id).
		Scan(&snap.Raw, &iso, &snap.State, &snap.Error, &snap.CleanupStatus, &snap.SinkReceipt, &snap.SubmittedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(iso), &snap.Isolation); err != nil {
		return fmt.Errorf("isolated job %s: isolation: %w", id, err)
	}
	var legacy int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id = ?", id).Scan(&legacy); err != nil {
		return err
	}
	if legacy > 0 {
		return domain.ErrIsolatedAmbiguous
	}
	var head, headJob string
	var gen int64
	err = tx.QueryRowContext(ctx, `SELECT head, head_job, head_generation, attempt
	  FROM isolated_placement_attempts WHERE member_job_id = ?`, id).Scan(&head, &headJob, &gen, &snap.Attempt)
	if errors.Is(err, sql.ErrNoRows) {
		// no member ledger row: a head's own isolated job (any id) reads its attempts from the
		// head history of its current generation; with none it is still inspectable.
		return headSnapshot(ctx, tx, snap)
	}
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(j.isolation_evidence_json, '[]')
	  FROM isolated_placement_attempts a LEFT JOIN isolated_jobs j ON j.id = a.member_job_id
	  WHERE a.head = ? AND a.head_job = ? AND a.head_generation = ? ORDER BY a.attempt`, head, headJob, gen)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ev string
		if err := rows.Scan(&ev); err != nil {
			return err
		}
		snap.Evidence = append(snap.Evidence, ev)
	}
	return rows.Err()
}

// headSnapshot fills snap for a head's isolated job inside the caller's transaction: the current
// attempt and its receipt from the stored intent (the receipt only when that very attempt
// completed), and every attempt's evidence of the current generation, oldest first.
func headSnapshot(ctx context.Context, tx Querier, snap *domain.IsolatedJobSnapshot) error {
	var gen int64
	var intentRaw string
	if err := tx.QueryRowContext(ctx, `SELECT head_generation, COALESCE(cluster_run_json, '')
	  FROM isolated_jobs WHERE id = ?`, snap.ID).Scan(&gen, &intentRaw); err != nil {
		return err
	}
	snap.SinkReceipt = ""
	var in domain.IsolatedHeadIntent
	if intentRaw != "" && json.Unmarshal([]byte(intentRaw), &in) == nil {
		snap.Attempt = in.Attempt
		if in.Completed && in.CompletedAttempt == in.Attempt {
			snap.SinkReceipt = in.SinkReceipt
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT attempt, entry_json FROM isolated_head_history
	  WHERE head_job = ? AND head_generation = ? ORDER BY attempt`, snap.ID, gen)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var attempt uint32
		var raw string
		if err := rows.Scan(&attempt, &raw); err != nil {
			return err
		}
		ev := "[]"
		var e domain.IsolatedHistoryEntry
		if json.Unmarshal([]byte(raw), &e) == nil && e.Resolved != nil && e.Resolved.IsolationEvidence != "" {
			ev = e.Resolved.IsolationEvidence
		}
		snap.Evidence = append(snap.Evidence, ev)
		if attempt > snap.Attempt {
			snap.Attempt = attempt
		}
	}
	return rows.Err()
}
