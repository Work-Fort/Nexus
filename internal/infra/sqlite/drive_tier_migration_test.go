// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestDriveTierMigration checks that existing drives become unpinned hot
// drives, and that the tier columns can be dropped again.
func TestDriveTierMigration(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	fsys, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 32); err != nil {
		t.Fatalf("up to 32: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO drives (id, name, size_bytes, mount_path, created_at) VALUES ('drv-1', 'one', 1, '/d', '2026-01-01T00:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 33); err != nil {
		t.Fatalf("up to 33: %v", err)
	}
	var tier string
	var pinHot int
	var at sql.NullString
	if err := db.QueryRow(`SELECT tier, pin_hot, tier_updated_at FROM drives WHERE id = 'drv-1'`).Scan(&tier, &pinHot, &at); err != nil {
		t.Fatal(err)
	}
	if tier != "hot" || pinHot != 0 || at.Valid {
		t.Fatalf("after migration: %q %d %v", tier, pinHot, at)
	}
	if _, err := p.DownTo(ctx, 32); err != nil {
		t.Fatalf("down to 32: %v", err)
	}
	var name string
	if err := db.QueryRow(`SELECT name FROM drives WHERE id = 'drv-1'`).Scan(&name); err != nil || name != "one" {
		t.Fatalf("after down: %q, %v", name, err)
	}
}
