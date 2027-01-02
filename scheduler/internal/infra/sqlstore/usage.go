package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const usageColumns = "id, machine, lane, slot, kind, job_id, owner, step, tool, job_kind, kind_source, server_kind, server_detail, start_ms, end_ms, source, approx, approx_reason, alerted"

const metaHeartbeat = "heartbeat"

func scanUsage(row scanner) (*domain.UsageInterval, error) {
	var iv domain.UsageInterval
	var end sql.NullInt64
	var approx, alerted int
	if err := row.Scan(&iv.ID, &iv.Machine, &iv.Lane, &iv.Slot, &iv.Kind, &iv.JobID, &iv.Owner, &iv.Step, &iv.Tool, &iv.JobKind, &iv.KindSource,
		&iv.ServerKind, &iv.ServerDetail, &iv.StartMS, &end, &iv.Source, &approx, &iv.ApproxReason, &alerted); err != nil {
		return nil, err
	}
	if end.Valid {
		v := end.Int64
		iv.EndMS = &v
	}
	iv.Approx, iv.Alerted = approx != 0, alerted != 0
	return &iv, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// insertUsage inserts iv in the caller's write transaction and sets its id.
func insertUsage(ctx context.Context, tx *transaction, iv *domain.UsageInterval) error {
	var end any
	if iv.EndMS != nil {
		end = *iv.EndMS
	}
	return tx.QueryRowContext(ctx, `INSERT INTO usage_intervals (machine, lane, slot, kind, job_id, owner, step, tool, job_kind, kind_source,
		server_kind, server_detail, start_ms, end_ms, source, approx, approx_reason, alerted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		iv.Machine, iv.Lane, iv.Slot, iv.Kind, iv.JobID, iv.Owner, iv.Step, iv.Tool, iv.JobKind, iv.KindSource,
		iv.ServerKind, iv.ServerDetail, iv.StartMS, end, iv.Source, b2i(iv.Approx), iv.ApproxReason, b2i(iv.Alerted)).Scan(&iv.ID)
}

func (s *Store) UsageTransition(ctx context.Context, lane domain.UsageLane, atMS int64, next *domain.UsageInterval) (*domain.UsageInterval, error) {
	tx, err := s.db.begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("usage transition: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	open, err := scanUsage(tx.QueryRowContext(ctx, "SELECT "+usageColumns+" FROM usage_intervals WHERE machine = ? AND lane = ? AND slot = ? AND end_ms IS NULL",
		lane.Machine, lane.Lane, lane.Slot))
	var closed *domain.UsageInterval
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("usage transition: %w", err)
	default:
		if atMS < open.StartMS {
			atMS = open.StartMS
		}
		if atMS == open.StartMS {
			// no length: nothing happened in it
			if _, err := tx.ExecContext(ctx, "DELETE FROM usage_intervals WHERE id = ?", open.ID); err != nil {
				return nil, fmt.Errorf("usage transition: %w", err)
			}
		} else if _, err := tx.ExecContext(ctx, "UPDATE usage_intervals SET end_ms = ? WHERE id = ?", atMS, open.ID); err != nil {
			return nil, fmt.Errorf("usage transition: %w", err)
		}
		end := atMS
		open.EndMS = &end
		closed = open
	}
	if next != nil {
		next.Machine, next.Lane, next.Slot, next.StartMS, next.EndMS = lane.Machine, lane.Lane, lane.Slot, atMS, nil
		if next.Source == "" {
			next.Source = domain.UsageSourceLive
		}
		if err := insertUsage(ctx, tx, next); err != nil {
			return nil, fmt.Errorf("usage transition: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO usage_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = CASE WHEN CAST(usage_meta.value AS BIGINT) > CAST(excluded.value AS BIGINT) THEN usage_meta.value ELSE excluded.value END",
		metaHeartbeat, strconv.FormatInt(atMS, 10)); err != nil {
		return nil, fmt.Errorf("usage transition: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("usage transition: %w", err)
	}
	return closed, nil
}

func (s *Store) UsageOpen(ctx context.Context, machine string) ([]domain.UsageInterval, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+usageColumns+" FROM usage_intervals WHERE machine = ? AND end_ms IS NULL ORDER BY lane, slot", machine)
	if err != nil {
		return nil, fmt.Errorf("usage open: %w", err)
	}
	return collectUsage(rows)
}

func collectUsage(rows *sql.Rows) ([]domain.UsageInterval, error) {
	defer rows.Close()
	var out []domain.UsageInterval
	for rows.Next() {
		iv, err := scanUsage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *iv)
	}
	return out, rows.Err()
}

func (s *Store) UsageClose(ctx context.Context, id, endMS int64, source string, approx bool, reason string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE usage_intervals SET end_ms = ?, source = ?, approx = ?, approx_reason = ? WHERE id = ? AND end_ms IS NULL AND start_ms <= ?",
		endMS, source, b2i(approx), reason, id, endMS)
	if err != nil {
		return fmt.Errorf("usage close: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("usage close %d: no such open interval, or it starts after %d: %w", id, endMS, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) UsageInsert(ctx context.Context, iv *domain.UsageInterval) error {
	if iv.EndMS == nil || *iv.EndMS < iv.StartMS {
		return fmt.Errorf("usage insert: an interval needs an end that is not before its start")
	}
	tx, err := s.db.begin(ctx)
	if err != nil {
		return fmt.Errorf("usage insert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_intervals WHERE machine = ? AND lane = ? AND slot = ?
		AND start_ms < ? AND (end_ms IS NULL OR end_ms > ?)`, iv.Machine, iv.Lane, iv.Slot, *iv.EndMS, iv.StartMS).Scan(&n); err != nil {
		return fmt.Errorf("usage insert: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("usage insert: the interval overlaps another of lane %s/%d", iv.Lane, iv.Slot)
	}
	if err := insertUsage(ctx, tx, iv); err != nil {
		return fmt.Errorf("usage insert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("usage insert: %w", err)
	}
	return nil
}

func (s *Store) UsageUpdate(ctx context.Context, iv *domain.UsageInterval) error {
	var end any
	if iv.EndMS != nil {
		end = *iv.EndMS
	}
	res, err := s.db.ExecContext(ctx, `UPDATE usage_intervals SET kind = ?, job_id = ?, owner = ?, step = ?, tool = ?, job_kind = ?, kind_source = ?,
		server_kind = ?, server_detail = ?, start_ms = ?, end_ms = ?, source = ?, approx = ?, approx_reason = ? WHERE id = ?`,
		iv.Kind, iv.JobID, iv.Owner, iv.Step, iv.Tool, iv.JobKind, iv.KindSource, iv.ServerKind, iv.ServerDetail, iv.StartMS, end,
		iv.Source, b2i(iv.Approx), iv.ApproxReason, iv.ID)
	if err != nil {
		return fmt.Errorf("usage update: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("usage update %d: %w", iv.ID, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) UsageList(ctx context.Context, f domain.UsageFilter) ([]domain.UsageInterval, error) {
	var where []string
	var args []any
	add := func(cond string, a ...any) { where, args = append(where, cond), append(args, a...) }
	if f.Machine != "" {
		add("machine = ?", f.Machine)
	}
	if f.Lane != "" {
		add("lane = ?", f.Lane)
	}
	if f.Slot >= 0 && f.Lane != "" {
		add("slot = ?", f.Slot)
	}
	if f.FromMS > 0 {
		add("(end_ms IS NULL OR end_ms > ?)", f.FromMS)
	}
	if f.ToMS > 0 {
		add("start_ms < ?", f.ToMS)
	}
	if f.JobID != "" {
		add("job_id = ?", f.JobID)
	}
	q := "SELECT " + usageColumns + " FROM usage_intervals"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY machine, lane, slot, start_ms, id"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("usage list: %w", err)
	}
	return collectUsage(rows)
}

func (s *Store) UsageSetAlerted(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE usage_intervals SET alerted = 1 WHERE id = ?", id); err != nil {
		return fmt.Errorf("usage alerted: %w", err)
	}
	return nil
}

func (s *Store) UsageHeartbeat(ctx context.Context, atMS int64) error {
	if _, err := s.db.ExecContext(ctx, "INSERT INTO usage_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = CASE WHEN CAST(usage_meta.value AS BIGINT) > CAST(excluded.value AS BIGINT) THEN usage_meta.value ELSE excluded.value END",
		metaHeartbeat, strconv.FormatInt(atMS, 10)); err != nil {
		return fmt.Errorf("usage heartbeat: %w", err)
	}
	return nil
}

func (s *Store) UsageLastHeartbeat(ctx context.Context) (int64, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM usage_meta WHERE key = ?", metaHeartbeat).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("usage heartbeat: %w", err)
	}
	return strconv.ParseInt(v, 10, 64)
}

func (s *Store) UsageSaveReading(ctx context.Context, r domain.EnergyReading) error {
	if _, err := s.db.ExecContext(ctx, "INSERT INTO usage_energy_readings (machine, at_ms, energy_uj, range_uj) VALUES (?, ?, ?, ?)",
		r.Machine, r.AtMS, int64(r.EnergyUJ), int64(r.RangeUJ)); err != nil {
		return fmt.Errorf("usage reading: %w", err)
	}
	return nil
}

func (s *Store) UsageReadings(ctx context.Context, machine string, fromMS, toMS int64) ([]domain.EnergyReading, error) {
	var where []string
	var args []any
	if machine != "" {
		where, args = append(where, "machine = ?"), append(args, machine)
	}
	if fromMS > 0 {
		where, args = append(where, "at_ms >= ?"), append(args, fromMS)
	}
	if toMS > 0 {
		where, args = append(where, "at_ms <= ?"), append(args, toMS)
	}
	q := "SELECT machine, at_ms, energy_uj, range_uj FROM usage_energy_readings"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY machine, at_ms, id", args...)
	if err != nil {
		return nil, fmt.Errorf("usage readings: %w", err)
	}
	defer rows.Close()
	var out []domain.EnergyReading
	for rows.Next() {
		var r domain.EnergyReading
		var e, rng int64
		if err := rows.Scan(&r.Machine, &r.AtMS, &e, &rng); err != nil {
			return nil, fmt.Errorf("usage readings: %w", err)
		}
		r.EnergyUJ, r.RangeUJ = uint64(e), uint64(rng)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UsageFirstReading(ctx context.Context, machine string) (int64, bool, error) {
	var at sql.NullInt64
	if err := s.db.QueryRowContext(ctx, "SELECT MIN(at_ms) FROM usage_energy_readings WHERE machine = ?", machine).Scan(&at); err != nil {
		return 0, false, fmt.Errorf("usage reading: %w", err)
	}
	return at.Int64, at.Valid, nil
}

func (s *Store) UsageMeta(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM usage_meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("usage meta: %w", err)
	}
	return v, true, nil
}

func (s *Store) UsageSetMeta(ctx context.Context, key, value string) error {
	if _, err := s.db.ExecContext(ctx, "INSERT INTO usage_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value); err != nil {
		return fmt.Errorf("usage meta: %w", err)
	}
	return nil
}

func (s *Store) UsageBackfill(ctx context.Context, machine string, build func(map[domain.UsageLane]int64) ([]domain.UsageInterval, error), check func([]domain.UsageInterval) error) error {
	tx, err := s.db.begin(ctx)
	if err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM usage_intervals WHERE machine = ? AND source = ?", machine, domain.UsageSourceBackfill); err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	rows, err := tx.QueryContext(ctx, "SELECT lane, slot, MIN(start_ms) FROM usage_intervals WHERE machine = ? GROUP BY lane, slot", machine)
	if err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	first := map[domain.UsageLane]int64{}
	for rows.Next() {
		var l domain.UsageLane
		var at int64
		l.Machine = machine
		if err := rows.Scan(&l.Lane, &l.Slot, &at); err != nil {
			_ = rows.Close()
			return fmt.Errorf("usage backfill: %w", err)
		}
		first[l] = at
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	built, err := build(first)
	if err != nil {
		return err
	}
	for i := range built {
		built[i].Machine, built[i].Source = machine, domain.UsageSourceBackfill
		if err := insertUsage(ctx, tx, &built[i]); err != nil {
			return fmt.Errorf("usage backfill: %w", err)
		}
	}
	rs, err := tx.QueryContext(ctx, "SELECT "+usageColumns+" FROM usage_intervals WHERE machine = ? ORDER BY lane, slot, start_ms, id", machine)
	if err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	all, err := collectUsage(rs)
	if err != nil {
		return err
	}
	if err := check(all); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("usage backfill: %w", err)
	}
	return nil
}
