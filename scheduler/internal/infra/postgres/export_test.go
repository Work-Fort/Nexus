// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"testing"
)

// LeaderKey is the advisory lock key of the leader of db's schema.
func LeaderKey(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var schema string
	if err := db.QueryRow("SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	return keysOf(schema).leader
}

// Fenced runs fn in a fenced write transaction.
func (s *Store) Fenced(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return s.fenced(ctx, func(tx *sql.Tx, _ int64) error { return fn(tx) })
}
