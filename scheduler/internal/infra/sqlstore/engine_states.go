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

const engineStateCols = "name, description, server, hash, created_at, updated_at, verify"

func scanEngineState(row scanner) (*domain.EngineState, error) {
	var s domain.EngineState
	var server, verify string
	var created, updated int64
	if err := row.Scan(&s.Name, &s.Description, &server, &s.Hash, &created, &updated, &verify); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(server), &s.Server); err != nil {
		return nil, fmt.Errorf("engine state %s: stored server block: %w", s.Name, err)
	}
	if verify != "" {
		var v domain.EngineVerify
		if json.Unmarshal([]byte(verify), &v) == nil {
			s.Verify = &v
		}
	}
	s.CreatedAt, s.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return &s, nil
}

func (s *Store) PutEngineState(ctx context.Context, st *domain.EngineState) (bool, error) {
	server, err := json.Marshal(st.Server)
	if err != nil {
		return false, fmt.Errorf("put engine state %s: %w", st.Name, err)
	}
	now := time.Now().UTC()
	st.UpdatedAt, st.Verify = now, nil
	res, err := s.db.ExecContext(ctx, "UPDATE engine_states SET description = ?, server = ?, hash = ?, updated_at = ?, verify = '' WHERE name = ?",
		st.Description, string(server), st.Hash, now.UnixNano(), st.Name)
	if err != nil {
		return false, fmt.Errorf("put engine state %s: %w", st.Name, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return false, nil
	}
	st.CreatedAt = now
	if _, err := s.db.ExecContext(ctx, "INSERT INTO engine_states ("+engineStateCols+") VALUES (?, ?, ?, ?, ?, ?, '')",
		st.Name, st.Description, string(server), st.Hash, now.UnixNano(), now.UnixNano()); err != nil {
		return false, fmt.Errorf("put engine state %s: %w", st.Name, err)
	}
	return true, nil
}

func (s *Store) GetEngineState(ctx context.Context, name string) (*domain.EngineState, error) {
	st, err := scanEngineState(s.db.QueryRowContext(ctx, "SELECT "+engineStateCols+" FROM engine_states WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("engine state %s: %w", name, domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("engine state %s: %w", name, err)
	}
	return st, nil
}

func (s *Store) ListEngineStates(ctx context.Context, limit, offset int) ([]*domain.EngineState, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM engine_states").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count engine states: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+engineStateCols+" FROM engine_states ORDER BY name LIMIT ? OFFSET ?", limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list engine states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*domain.EngineState
	for rows.Next() {
		st, err := scanEngineState(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("list engine states: %w", err)
		}
		out = append(out, st)
	}
	return out, total, rows.Err()
}

func (s *Store) DeleteEngineState(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM engine_states WHERE name = ?", name)
	if err != nil {
		return fmt.Errorf("delete engine state %s: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("engine state %s: %w", name, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) SetEngineVerify(ctx context.Context, name, hash string, v domain.EngineVerify) (bool, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return false, fmt.Errorf("engine state %s: %w", name, err)
	}
	res, err := s.db.ExecContext(ctx, "UPDATE engine_states SET verify = ? WHERE name = ? AND hash = ?", string(b), name, hash)
	if err != nil {
		return false, fmt.Errorf("engine state %s: %w", name, err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
