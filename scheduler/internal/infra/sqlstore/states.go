package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// keepStateChanges is how many lines of the state log are kept.
const keepStateChanges = 500

func scanState(row scanner) (*domain.NamedState, error) {
	var s domain.NamedState
	var server string
	var created, updated int64
	if err := row.Scan(&s.Name, &s.Description, &server, &created, &updated, &s.Seed); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(server), &s.Server); err != nil {
		return nil, fmt.Errorf("state %s: stored server block: %w", s.Name, err)
	}
	s.CreatedAt, s.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return &s, nil
}

func (s *Store) PutState(ctx context.Context, st *domain.NamedState) (bool, error) {
	server, err := json.Marshal(st.Server)
	if err != nil {
		return false, fmt.Errorf("put state %s: %w", st.Name, err)
	}
	now := time.Now().UTC()
	st.UpdatedAt = now
	res, err := s.db.ExecContext(ctx, "UPDATE states SET description = ?, server = ?, updated_at = ?, seed = ? WHERE name = ?",
		st.Description, string(server), now.UnixNano(), st.Seed, st.Name)
	if err != nil {
		return false, fmt.Errorf("put state %s: %w", st.Name, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return false, nil
	}
	st.CreatedAt = now
	if _, err := s.db.ExecContext(ctx, "INSERT INTO states (name, description, server, created_at, updated_at, seed) VALUES (?, ?, ?, ?, ?, ?)",
		st.Name, st.Description, string(server), now.UnixNano(), now.UnixNano(), st.Seed); err != nil {
		return false, fmt.Errorf("put state %s: %w", st.Name, err)
	}
	return true, nil
}

func (s *Store) GetState(ctx context.Context, name string) (*domain.NamedState, error) {
	st, err := scanState(s.db.QueryRowContext(ctx, "SELECT name, description, server, created_at, updated_at, seed FROM states WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("state %s: %w", name, domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", name, err)
	}
	return st, nil
}

func (s *Store) ListStates(ctx context.Context, limit, offset int) ([]*domain.NamedState, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM states").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count states: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT name, description, server, created_at, updated_at, seed FROM states ORDER BY name LIMIT ? OFFSET ?", limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*domain.NamedState
	for rows.Next() {
		st, err := scanState(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("list states: %w", err)
		}
		out = append(out, st)
	}
	return out, total, rows.Err()
}

func (s *Store) DeleteState(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM states WHERE name = ?", name)
	if err != nil {
		return fmt.Errorf("delete state %s: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("state %s: %w", name, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) AddStateChange(ctx context.Context, c domain.StateChange) error {
	if c.At.IsZero() {
		c.At = time.Now().UTC()
	}
	body, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("add state change: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO state_changes (at, body) VALUES (?, ?)", c.At.UnixNano(), string(body)); err != nil {
		return fmt.Errorf("add state change: %w", err)
	}
	_, _ = s.db.ExecContext(ctx, "DELETE FROM state_changes WHERE id <= (SELECT MAX(id) FROM state_changes) - ?", keepStateChanges)
	return nil
}

func (s *Store) ListStateChanges(ctx context.Context, limit int) ([]domain.StateChange, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT body FROM state_changes ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("list state changes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.StateChange
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("list state changes: %w", err)
		}
		var c domain.StateChange
		if json.Unmarshal([]byte(body), &c) == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func (s *Store) AppliedSeed(ctx context.Context, name string) (string, bool, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, "SELECT hash FROM state_seeds WHERE name = ?", name).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("seed %s: %w", name, err)
	}
	return hash, true, nil
}

func (s *Store) MarkSeed(ctx context.Context, name, hash string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO state_seeds (name, hash, applied_at) VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET hash = excluded.hash, applied_at = excluded.applied_at",
		name, hash, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("mark seed %s: %w", name, err)
	}
	return nil
}
