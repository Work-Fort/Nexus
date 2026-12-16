// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestDriveAttachmentsMigration checks that drives attached before the
// attachment table existed keep their attachment and mount mode.
func TestDriveAttachmentsMigration(t *testing.T) {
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
	if _, err := p.UpTo(ctx, 25); err != nil {
		t.Fatalf("up to 25: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO vms (id, name, image, runtime, state) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped')`,
		`INSERT INTO drives (id, name, size_bytes, mount_path, vm_id, read_only) VALUES ('d-ro', 'ro', 1, '/a', 'vm-1', 1)`,
		`INSERT INTO drives (id, name, size_bytes, mount_path, vm_id, read_only) VALUES ('d-rw', 'rw', 1, '/b', 'vm-1', 0)`,
		`INSERT INTO drives (id, name, size_bytes, mount_path) VALUES ('d-free', 'free', 1, '/c')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 26); err != nil {
		t.Fatalf("up to 26: %v", err)
	}

	rows, err := db.Query(`SELECT drive_id, vm_id, read_only FROM drive_attachments ORDER BY drive_id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var drive, vm string
		var ro int
		if err := rows.Scan(&drive, &vm, &ro); err != nil {
			t.Fatal(err)
		}
		got = append(got, drive+"/"+vm+"/"+map[int]string{0: "rw", 1: "ro"}[ro])
	}
	rows.Close()
	if want := []string{"d-ro/vm-1/ro", "d-rw/vm-1/rw"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("attachments = %v, want %v", got, want)
	}
	var stale int
	if err := db.QueryRow(`SELECT COUNT(*) FROM drives WHERE vm_id IS NOT NULL OR read_only <> 0`).Scan(&stale); err != nil || stale != 0 {
		t.Fatalf("legacy columns not cleared: %d, %v", stale, err)
	}

	if _, err := p.DownTo(ctx, 25); err != nil {
		t.Fatalf("down to 25: %v", err)
	}
	var vmID sql.NullString
	var ro int
	if err := db.QueryRow(`SELECT vm_id, read_only FROM drives WHERE id = 'd-ro'`).Scan(&vmID, &ro); err != nil || vmID.String != "vm-1" || ro != 1 {
		t.Fatalf("down: d-ro = (%v, %d, %v)", vmID, ro, err)
	}
}
