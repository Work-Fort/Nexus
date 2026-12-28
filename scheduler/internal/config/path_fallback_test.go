// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathFallbackOrder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("NEXUS_CONFIG", "")
	sys := filepath.Join(dir, "etc", "config.yaml")
	old := SystemPath
	SystemPath = sys
	t.Cleanup(func() { SystemPath = old })
	user := filepath.Join(dir, "xdg", Name, "config.yaml")

	if got := Path(); got != user {
		t.Fatalf("neither file: got %q want %q", got, user)
	}
	if err := os.MkdirAll(filepath.Dir(sys), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Path(); got != sys {
		t.Fatalf("system only: got %q want %q", got, sys)
	}
	if err := os.MkdirAll(filepath.Dir(user), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Path(); got != user {
		t.Fatalf("user file wins: got %q want %q", got, user)
	}
	t.Setenv("NEXUS_CONFIG", "/explicit/config.yaml")
	if got := Path(); got != "/explicit/config.yaml" {
		t.Fatalf("NEXUS_CONFIG wins: got %q", got)
	}
}
