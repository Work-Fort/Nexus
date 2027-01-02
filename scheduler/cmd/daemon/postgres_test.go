// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A daemon on PostgreSQL writes no database and no lock file, and stops with an error when
// another daemon takes the leadership.
func TestDaemonOnPostgres(t *testing.T) {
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
	db, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	schema := "daemon_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + schema + " CASCADE") })
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	dir := t.TempDir()
	t.Chdir(dir) // a DSN taken for a path would end up here
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	addr := heldTCPAddr(t)
	if err := os.Mkdir(filepath.Join(dir, "fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("scheduler:\n  listen: [%q]\n  db: %q\n  results_root: %q\n  log_level: error\n  machine: {name: node-a, kind: fake, fake_root: %q}\n  baseline: {manage: false}\n  runner: {step_launch: child}\n",
		addr, u.String(), filepath.Join(dir, "results"), filepath.Join(dir, "fake"))
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, "test") }()

	waitCtx, waitCancel := testWaitContext(t, ctx)
	defer waitCancel()
	var health struct{ Status string }
	if err := waitForJSON(waitCtx, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/v1/health", done, &health); err != nil || health.Status != "healthy" {
		t.Fatalf("health = %+v, %v", health, err)
	}
	if _, err := db.Exec("UPDATE " + schema + ".scheduler_leadership SET epoch = epoch + 1"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, domain.ErrLeadershipLost) {
			t.Errorf("Run = %v, want ErrLeadershipLost", err)
		}
	case <-waitCtx.Done():
		t.Fatal("the daemon went on without the leadership")
	}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && (strings.Contains(d.Name(), ".db") || strings.HasSuffix(d.Name(), ".lock") || strings.HasPrefix(d.Name(), "postgres")) {
			t.Errorf("the daemon wrote %s", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
