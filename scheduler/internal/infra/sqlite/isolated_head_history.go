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

// RecordIsolatedHistory upserts one attempt of a head job's generation history.
func (s *Store) RecordIsolatedHistory(ctx context.Context, e domain.IsolatedHistoryEntry) error {
	return s.immediate(ctx, func(c *sql.Conn) error { return recordHistory(ctx, c, e) })
}

// recordHistory upserts e inside the caller's BEGIN IMMEDIATE transaction, refusing any update
// that would regress the stored entry (domain.IsolatedHistoryEntryMonotonic) or move the attempt
// to another member. A "reported" outcome (an other_attempts echo) never replaces the outcome the
// head recorded from the attempt's own answer.
func recordHistory(ctx context.Context, c *sql.Conn, e domain.IsolatedHistoryEntry) error {
	var prevRaw string
	err := c.QueryRowContext(ctx, `SELECT entry_json FROM isolated_head_history WHERE head_job = ? AND head_generation = ? AND attempt = ?`,
		e.Binding.HeadJob, e.Binding.HeadGeneration, e.Binding.Attempt).Scan(&prevRaw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		var prev domain.IsolatedHistoryEntry
		if err := json.Unmarshal([]byte(prevRaw), &prev); err != nil {
			return fmt.Errorf("isolated head history %s/%d/%d: corrupt stored entry: %w", e.Binding.HeadJob, e.Binding.HeadGeneration, e.Binding.Attempt, err)
		}
		if err := domain.IsolatedHistoryEntryMonotonic(prev, e); err != nil {
			return err
		}
		stoppedNow := prev.Outcome == string(domain.CancelRequested) && e.Resolved != nil &&
			domain.IsolatedStateTerminal(strings.ToLower(e.Resolved.JobState))
		if e.Outcome == "reported" && prev.Outcome != "" && !stoppedNow {
			e.Outcome = prev.Outcome
		}
	}
	{
		_, err := c.ExecContext(ctx, `INSERT INTO isolated_head_history (head_job, head_generation, attempt, member, entry_json, updated_at)
		  VALUES (?,?,?,?,?,?) ON CONFLICT (head_job, head_generation, attempt) DO UPDATE SET member = excluded.member,
		  entry_json = excluded.entry_json, updated_at = excluded.updated_at`,
			e.Binding.HeadJob, e.Binding.HeadGeneration, e.Binding.Attempt, e.Binding.Member, mustJSON(e),
			time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}
}

// IsolatedHistory lists a generation's attempts across all members, by attempt.
func (s *Store) IsolatedHistory(ctx context.Context, headJob string, gen uint64) ([]domain.IsolatedHistoryEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT entry_json FROM isolated_head_history WHERE head_job = ? AND head_generation = ? ORDER BY attempt`, headJob, gen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.IsolatedHistoryEntry
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var e domain.IsolatedHistoryEntry
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
