// SPDX-License-Identifier: Apache-2.0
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

// isNoSuchTable: a read-only open of a database that was never migrated this far.
func (s *Store) isNoSuchTable(err error) bool { return err != nil && s.db.d.IsNoTable(err) }

func (s *Store) listNamedJSON(ctx context.Context, table string) (map[string]json.RawMessage, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, payload FROM "+table+" ORDER BY name")
	if err != nil {
		if s.isNoSuchTable(err) {
			return map[string]json.RawMessage{}, nil
		}
		return nil, fmt.Errorf("list %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var name, payload string
		if err := rows.Scan(&name, &payload); err != nil {
			return nil, fmt.Errorf("scan %s: %w", table, err)
		}
		out[name] = json.RawMessage(payload)
	}
	return out, rows.Err()
}

func (s *Store) upsertNamedJSON(ctx context.Context, table, keyCol, name string, payload json.RawMessage) error {
	now := time.Now().UTC().UnixNano()
	q := "INSERT INTO " + table + " (" + keyCol + ", payload, updated_at) VALUES (?, ?, ?) " +
		"ON CONFLICT(" + keyCol + ") DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at"
	if _, err := s.db.ExecContext(ctx, q, name, string(payload), now); err != nil {
		return fmt.Errorf("put %s %s: %w", table, name, err)
	}
	return nil
}

func (s *Store) deleteNamed(ctx context.Context, table, keyCol, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+keyCol+" = ?", name)
	if err != nil {
		return fmt.Errorf("delete %s %s: %w", table, name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%s %s: %w", table, name, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) ListConfigTools(ctx context.Context) (map[string]json.RawMessage, error) {
	return s.listNamedJSON(ctx, "config_tools")
}

func (s *Store) PutConfigTool(ctx context.Context, name string, payload json.RawMessage) error {
	return s.upsertNamedJSON(ctx, "config_tools", "name", name, payload)
}

func (s *Store) DeleteConfigTool(ctx context.Context, name string) error {
	return s.deleteNamed(ctx, "config_tools", "name", name)
}

func (s *Store) ListConfigEngines(ctx context.Context) (map[string]json.RawMessage, error) {
	return s.listNamedJSON(ctx, "config_engines")
}

func (s *Store) PutConfigEngine(ctx context.Context, name string, payload json.RawMessage) error {
	return s.upsertNamedJSON(ctx, "config_engines", "name", name, payload)
}

func (s *Store) DeleteConfigEngine(ctx context.Context, name string) error {
	return s.deleteNamed(ctx, "config_engines", "name", name)
}

func (s *Store) GetConfigSection(ctx context.Context, section string) (json.RawMessage, bool, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM config_sections WHERE section = ?", section).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) || s.isNoSuchTable(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get config section %s: %w", section, err)
	}
	return json.RawMessage(payload), true, nil
}

func (s *Store) PutConfigSection(ctx context.Context, section string, payload json.RawMessage) error {
	return s.upsertNamedJSON(ctx, "config_sections", "section", section, payload)
}

func (s *Store) DeleteConfigSection(ctx context.Context, section string) error {
	return s.deleteNamed(ctx, "config_sections", "section", section)
}
