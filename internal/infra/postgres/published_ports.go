// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.PublishStore = (*Store)(nil)

// GetNodeSetting returns a node setting's value, "" when unset.
func (s *Store) GetNodeSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM node_settings WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get node setting %s: %w", key, err)
	}
	return v, nil
}

// SetNodeSetting stores a node setting.
func (s *Store) SetNodeSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_settings (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, value)
	if err != nil {
		return fmt.Errorf("set node setting %s: %w", key, err)
	}
	return nil
}

// ListPublishedPorts returns every host port allocation, by port.
func (s *Store) ListPublishedPorts(ctx context.Context) ([]domain.PublishedPort, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT vm_id, endpoint, host_port FROM published_ports ORDER BY host_port`)
	if err != nil {
		return nil, fmt.Errorf("list published ports: %w", err)
	}
	defer rows.Close()
	var out []domain.PublishedPort
	for rows.Next() {
		var p domain.PublishedPort
		if err := rows.Scan(&p.VMID, &p.Endpoint, &p.HostPort); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddPublishedPort stores a host port allocation.
func (s *Store) AddPublishedPort(ctx context.Context, p domain.PublishedPort) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO published_ports (vm_id, endpoint, host_port) VALUES ($1, $2, $3)`,
		p.VMID, p.Endpoint, p.HostPort)
	return mapUnique(err, fmt.Sprintf("published port %d", p.HostPort))
}

// DeletePublishedPort frees a (vm, endpoint)'s host port; freeing none is fine.
func (s *Store) DeletePublishedPort(ctx context.Context, vmID, endpoint string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM published_ports WHERE vm_id = $1 AND endpoint = $2`, vmID, endpoint); err != nil {
		return fmt.Errorf("delete published port: %w", err)
	}
	return nil
}
