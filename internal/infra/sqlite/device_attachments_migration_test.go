// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestDeviceAttachmentsMigration checks that devices attached before the
// attachment table existed keep their attachment, and that new columns get
// their defaults.
func TestDeviceAttachmentsMigration(t *testing.T) {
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
	if _, err := p.UpTo(ctx, 42); err != nil {
		t.Fatalf("up to 42: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO vms (id, name, image, runtime, state) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped')`,
		`INSERT INTO devices (id, name, host_path, container_path, permissions, gid, vm_id, created_at) VALUES ('dev-a', 'a', '/dev/null', '/dev/x', 'rw', 0, 'vm-1', '2026-01-01T00:00:00Z')`,
		`INSERT INTO devices (id, name, host_path, container_path, permissions, gid, created_at) VALUES ('dev-free', 'free', '/dev/zero', '/dev/y', 'rw', 0, '2026-01-01T00:00:00Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 43); err != nil {
		t.Fatalf("up to 43: %v", err)
	}
	var dev, vm string
	if err := db.QueryRow(`SELECT device_id, vm_id FROM device_attachments`).Scan(&dev, &vm); err != nil || dev != "dev-a" || vm != "vm-1" {
		t.Fatalf("attachment = %q/%q, %v", dev, vm, err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM device_attachments`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("attachments = %d, %v", n, err)
	}
	var classes, class string
	var shared int
	if err := db.QueryRow(`SELECT device_classes FROM vms WHERE id = 'vm-1'`).Scan(&classes); err != nil || classes != "[]" {
		t.Fatalf("device_classes = %q, %v", classes, err)
	}
	if err := db.QueryRow(`SELECT class, shared FROM devices WHERE id = 'dev-a'`).Scan(&class, &shared); err != nil || class != "" || shared != 0 {
		t.Fatalf("class/shared = %q/%d, %v", class, shared, err)
	}
	if _, err := p.DownTo(ctx, 42); err != nil {
		t.Fatalf("down to 42: %v", err)
	}
	var back sql.NullString
	if err := db.QueryRow(`SELECT vm_id FROM devices WHERE id = 'dev-a'`).Scan(&back); err != nil || back.String != "vm-1" {
		t.Fatalf("down: vm_id = %v, %v", back, err)
	}
}
