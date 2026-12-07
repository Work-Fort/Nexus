package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// machine.name defaults to the OS hostname and must be a short name.
func TestMachineName(t *testing.T) {
	dir := t.TempDir()
	load := func(extra string) (*Config, error) {
		path := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(path, []byte("listen: 127.0.0.1:8377\n"+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	c, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	host, _ := os.Hostname()
	if ValidMachineName(host) && c.Machine.Name != host {
		t.Errorf("default name = %q, hostname %q", c.Machine.Name, host)
	}
	if c.Machine.Name == "" {
		t.Error("no default name")
	}
	c, err = load("machine:\n  name: strix-1.lab\n")
	if err != nil || c.Machine.Name != "strix-1.lab" {
		t.Fatalf("explicit: %q %v", c.Machine.Name, err)
	}
	for _, name := range []string{"a", "A9._-x", strings.Repeat("a", 63)} {
		if !ValidMachineName(name) {
			t.Errorf("%q refused", name)
		}
	}
	for _, name := range []string{"", "-a", ".a", "a b", "a/b", "a;b", strings.Repeat("a", 64), "naïve"} {
		if ValidMachineName(name) {
			t.Errorf("%q accepted", name)
		}
	}
	c.Machine.Name = "bad name"
	if err := c.Validate(filepath.Join(dir, "config.yaml")); err == nil || !strings.Contains(err.Error(), "machine.name") {
		t.Errorf("validate: %v", err)
	}
}
