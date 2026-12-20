// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestExitDetailMigration checks that exits recorded before the exit_detail
// column existed are kept, and that the column can be dropped again.
func TestExitDetailMigration(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		t.Fatal(err)
	}
	fsys, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 26); err != nil {
		t.Fatalf("up to 26: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO vms (id, name, image, runtime, state, last_exit_code, exit_reason) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped', 3, 'crashed')`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 27); err != nil {
		t.Fatalf("up to 27: %v", err)
	}
	var code int
	var reason, detail string
	if err := db.QueryRow(`SELECT last_exit_code, exit_reason, exit_detail FROM vms WHERE id = 'vm-1'`).Scan(&code, &reason, &detail); err != nil {
		t.Fatal(err)
	}
	if code != 3 || reason != "crashed" || detail != "" {
		t.Fatalf("after migration: %d %q %q", code, reason, detail)
	}
	if _, err := p.DownTo(ctx, 26); err != nil {
		t.Fatalf("down to 26: %v", err)
	}
	if err := db.QueryRow(`SELECT exit_reason FROM vms WHERE id = 'vm-1'`).Scan(&reason); err != nil || reason != "crashed" {
		t.Fatalf("after down: %q, %v", reason, err)
	}
}
