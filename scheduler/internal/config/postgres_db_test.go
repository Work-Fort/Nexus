// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func TestPostgresDB(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	path := filepath.Join(t.TempDir(), "config.yaml")
	dsn := "postgres://u:sekret@db.example:5432/nexus?sslmode=require&password=sekret"
	if err := os.WriteFile(path, []byte("scheduler:\n  db: \""+dsn+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.PostgresDB() || c.DB != dsn {
		t.Errorf("db = %q, postgres = %v", c.DB, c.PostgresDB())
	}
	p := c.ResolvedPaths()
	if p["db"] != "postgres://db.example:5432/nexus" {
		t.Errorf("shown db = %q", p["db"])
	}
	if _, ok := p["db_wal"]; ok {
		t.Error("PostgreSQL has no -wal file")
	}
	if want := filepath.Join(data, "nexus"); c.StateDir() != want {
		t.Errorf("state dir = %q, want %q", c.StateDir(), want)
	}
	c.DB = "/srv/nexus/state.db"
	if c.PostgresDB() || c.StateDir() != "/srv/nexus" {
		t.Errorf("SQLite: postgres = %v, state dir = %q", c.PostgresDB(), c.StateDir())
	}
}
