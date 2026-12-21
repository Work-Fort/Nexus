// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestMemoryMiBMigration checks that memory limits stored in GiB become MiB
// (x 1024), and that going down rounds a MiB limit up to whole GiB.
func TestMemoryMiBMigration(t *testing.T) {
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
	if _, err := p.UpTo(ctx, 27); err != nil {
		t.Fatalf("up to 27: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO vms (id, name, image, runtime, state, memory_gib) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped', 2)`,
		`INSERT INTO vms (id, name, image, runtime, state, memory_gib) VALUES ('vm-2', 'two', 'img', 'rt', 'stopped', 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 28); err != nil {
		t.Fatalf("up to 28: %v", err)
	}
	mib := func(id string) int {
		t.Helper()
		var v int
		if err := db.QueryRow(`SELECT memory_mib FROM vms WHERE id = ?`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := mib("vm-1"); got != 2048 {
		t.Errorf("vm-1 memory_mib = %d, want 2048", got)
	}
	if got := mib("vm-2"); got != 0 {
		t.Errorf("vm-2 memory_mib = %d, want 0", got)
	}
	if _, err := db.Exec(`UPDATE vms SET memory_mib = 768 WHERE id = 'vm-2'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, 27); err != nil {
		t.Fatalf("down to 27: %v", err)
	}
	var gib int
	if err := db.QueryRow(`SELECT memory_gib FROM vms WHERE id = 'vm-2'`).Scan(&gib); err != nil || gib != 1 {
		t.Fatalf("after down: vm-2 memory_gib = %d, %v; want 1", gib, err)
	}
}
