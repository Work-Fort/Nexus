// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"database/sql"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/postgres"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/storetest"
)

// testDSN returns a DSN whose search_path is a fresh schema that is dropped when the test
// ends. It skips when NEXUS_DB is not a PostgreSQL URL, unless REQUIRE_POSTGRES is set, in
// which case it fails.
func testDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("NEXUS_DB")
	if !strings.HasPrefix(base, "postgres://") && !strings.HasPrefix(base, "postgresql://") {
		if os.Getenv("REQUIRE_POSTGRES") != "" {
			t.Fatal("REQUIRE_POSTGRES is set but NEXUS_DB is not a postgres:// URL")
		}
		t.Skip("NEXUS_DB is not a postgres:// URL")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("NEXUS_DB is not a valid URL") // the error would include the password
	}
	db := admin(t, base)
	schema := "scheduler_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// admin is a plain connection to dsn, outside any store.
func admin(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

// pgStore is what the PostgreSQL store has for these tests.
type pgStore interface {
	storetest.Store
	domain.CloudStepStore
	Leadership() domain.Leadership
	Fenced(ctx context.Context, fn func(tx *sql.Tx) error) error
}

func openStore(dsn string) (pgStore, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := postgres.Open(ctx, dsn, quiet())
	if err != nil {
		return nil, err // not a nil *Store in the interface
	}
	return s, nil
}

// TestConformance runs the shared store suite against PostgreSQL, each test in a schema of
// its own.
func TestConformance(t *testing.T) {
	testDSN(t) // skip early, once, when there is no database
	storetest.RunAll(t, func(t *testing.T) func() (storetest.Store, error) {
		dsn := testDSN(t)
		return func() (storetest.Store, error) { return openStore(dsn) }
	})
}
