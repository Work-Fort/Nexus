package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// The paths a daemon uses are what Load resolves them to: an empty db is the default
// database, not the empty string a backup script would otherwise read.
func TestResolvedPathsEmptyDB(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	c := load(t, "db: \"\"\nresults_root: /var/tmp/r\n")
	want := filepath.Join(data, Name, Name+".db")
	p := c.ResolvedPaths()
	if p["db"] != want {
		t.Errorf("db = %q, want %q", p["db"], want)
	}
	if p["db_wal"] != want+"-wal" || p["db_shm"] != want+"-shm" {
		t.Errorf("wal and shm = %q, %q", p["db_wal"], p["db_shm"])
	}
	if p["results_root"] != "/var/tmp/r" {
		t.Errorf("results_root = %q", p["results_root"])
	}
	if p["baseline_backup"] != "~/.local/share/nexus/gufo.container.baseline" {
		t.Errorf("baseline_backup = %q", p["baseline_backup"])
	}
}

func TestResolvedPathsSetDB(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	c := load(t, "db: /srv/nexus/state.db\n")
	if p := c.ResolvedPaths(); p["db"] != "/srv/nexus/state.db" || p["db_wal"] != "/srv/nexus/state.db-wal" {
		t.Errorf("absolute db: %v", p)
	}
	c = load(t, "db: ~/lead/state.db\n")
	want := filepath.Join(home, "lead", "state.db")
	if p := c.ResolvedPaths(); p["db"] != want || !strings.HasSuffix(p["db_shm"], "state.db-shm") {
		t.Errorf("~/ db: %v, want %q", p, want)
	}
}
