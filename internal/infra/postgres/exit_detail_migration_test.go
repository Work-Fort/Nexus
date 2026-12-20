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

// TestExitDetailMigration checks that exits recorded before the exit_detail
// column existed are kept, and that the column can be dropped again.
func TestExitDetailMigration(t *testing.T) {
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
	if _, err := p.UpTo(ctx, 15); err != nil {
		t.Fatalf("up to 15: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO vms (id, name, image, runtime, state, last_exit_code, exit_reason) VALUES ('vm-1', 'one', 'img', 'rt', 'stopped', 3, 'crashed')`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 16); err != nil {
		t.Fatalf("up to 16: %v", err)
	}
	var code int
	var reason, detail string
	if err := db.QueryRow(`SELECT last_exit_code, exit_reason, exit_detail FROM vms WHERE id = 'vm-1'`).Scan(&code, &reason, &detail); err != nil {
		t.Fatal(err)
	}
	if code != 3 || reason != "crashed" || detail != "" {
		t.Fatalf("after migration: %d %q %q", code, reason, detail)
	}
	if _, err := p.DownTo(ctx, 15); err != nil {
		t.Fatalf("down to 15: %v", err)
	}
	if err := db.QueryRow(`SELECT exit_reason FROM vms WHERE id = 'vm-1'`).Scan(&reason); err != nil || reason != "crashed" {
		t.Fatalf("after down: %q, %v", reason, err)
	}
}
