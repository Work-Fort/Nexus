// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/pkg/nxid"
	"github.com/pressly/goose/v3"
)

// TestDriveAttachmentsMigration checks that drives attached before the
// attachment table existed keep their attachment and mount mode.
func TestDriveAttachmentsMigration(t *testing.T) {
	base := os.Getenv("NEXUS_DB")
	if !strings.HasPrefix(base, "postgres://") && !strings.HasPrefix(base, "postgresql://") {
		if os.Getenv("REQUIRE_POSTGRES") != "" {
			t.Fatal("REQUIRE_POSTGRES is set but NEXUS_DB is not a postgres:// URL")
		}
		t.Skip("NEXUS_DB is not a postgres:// URL")
	}
	ctx := context.Background()
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "nexus_test_" + strings.ToLower(nxid.New())
	if _, err := admin.Exec(`CREATE SCHEMA "` + schema + `"`); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	defer admin.Exec(`DROP SCHEMA "` + schema + `" CASCADE`) //nolint:errcheck // test cleanup
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("NEXUS_DB is not a valid URL")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fsys, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 14); err != nil {
		t.Fatalf("up to 14: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO vms (id, name, image, runtime, state) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped')`,
		`INSERT INTO drives (id, name, size_bytes, mount_path, vm_id, read_only) VALUES ('d-ro', 'ro', 1, '/a', 'vm-1', TRUE)`,
		`INSERT INTO drives (id, name, size_bytes, mount_path, vm_id, read_only) VALUES ('d-rw', 'rw', 1, '/b', 'vm-1', FALSE)`,
		`INSERT INTO drives (id, name, size_bytes, mount_path) VALUES ('d-free', 'free', 1, '/c')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 15); err != nil {
		t.Fatalf("up to 15: %v", err)
	}

	rows, err := db.Query(`SELECT drive_id, vm_id, read_only FROM drive_attachments ORDER BY drive_id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var drive, vm string
		var ro bool
		if err := rows.Scan(&drive, &vm, &ro); err != nil {
			t.Fatal(err)
		}
		mode := "rw"
		if ro {
			mode = "ro"
		}
		got = append(got, drive+"/"+vm+"/"+mode)
	}
	rows.Close()
	if want := []string{"d-ro/vm-1/ro", "d-rw/vm-1/rw"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("attachments = %v, want %v", got, want)
	}
	var stale int
	if err := db.QueryRow(`SELECT COUNT(*) FROM drives WHERE vm_id IS NOT NULL OR read_only`).Scan(&stale); err != nil || stale != 0 {
		t.Fatalf("legacy columns not cleared: %d, %v", stale, err)
	}

	if _, err := p.DownTo(ctx, 14); err != nil {
		t.Fatalf("down to 14: %v", err)
	}
	var vmID sql.NullString
	var ro bool
	if err := db.QueryRow(`SELECT vm_id, read_only FROM drives WHERE id = 'd-ro'`).Scan(&vmID, &ro); err != nil || vmID.String != "vm-1" || !ro {
		t.Fatalf("down: d-ro = (%v, %v, %v)", vmID, ro, err)
	}
}
