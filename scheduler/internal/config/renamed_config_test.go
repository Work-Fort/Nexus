// SPDX-License-Identifier: Apache-2.0
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A renamed key is refused with a message naming its replacement, from the file and from the
// environment, rather than silently ignored.
func TestLoadRefusesRenamedKeys(t *testing.T) {
	want := "scheduler.interactive.away_borrow_memory_gib was renamed to scheduler.interactive.lend_memory_gib"

	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		doc := "interactive:\n  enabled: true\n  away_borrow_memory_gib: 16\n"
		if err := os.WriteFile(path, nest(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Load = %v, want an error containing %q", err, want)
		}
	})

	t.Run("env", func(t *testing.T) {
		t.Setenv(EnvPrefix+"INTERACTIVE__AWAY_BORROW_MEMORY_GIB", "16")
		_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Load = %v, want an error containing %q", err, want)
		}
	})

	t.Run("new key", func(t *testing.T) {
		c := load(t, "interactive:\n  enabled: true\n  lend_memory_gib: 16\n")
		if c.Interactive == nil || c.Interactive.LendMemoryGiB != 16 {
			t.Fatalf("interactive = %+v, want lend_memory_gib 16", c.Interactive)
		}
	})
}
