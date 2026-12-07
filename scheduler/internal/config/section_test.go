package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nest puts a document of the scheduler's keys under the scheduler: section of nexus's file.
func nest(doc string) []byte {
	var b strings.Builder
	b.WriteString("scheduler:\n")
	for _, l := range strings.Split(doc, "\n") {
		if l != "" {
			b.WriteString("  " + l)
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func writeFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The scheduler reads its own section: the VM service's top-level keys, even those with the
// same names (listen, db), do not reach it.
func TestLoadReadsOnlyTheSchedulerSection(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	path := writeFile(t, "listen: 127.0.0.1:9600\ndb: /elsewhere/vm.db\nnetwork-enabled: false\n"+
		"scheduler:\n  enabled: true\n  listen: 127.0.0.1:18377\n  machine: {name: box}\n")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled || len(c.Listen) != 1 || c.Listen[0] != "127.0.0.1:18377" || c.Machine.Name != "box" {
		t.Errorf("enabled %v, listen %v, machine %q", c.Enabled, c.Listen, c.Machine.Name)
	}
	if c.DB != filepath.Join(DataDir(), "nexus.db") {
		t.Errorf("db %q: the VM service's db reached the scheduler", c.DB)
	}
}

// Without a section, or without a file, the scheduler is off and has its defaults.
func TestLoadWithoutSection(t *testing.T) {
	for name, path := range map[string]string{
		"no section": writeFile(t, "listen: 127.0.0.1:9600\n"),
		"no file":    filepath.Join(t.TempDir(), "absent.yaml"),
	} {
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Enabled || len(c.Listen) != 1 || c.Listen[0] != "127.0.0.1:8377" {
			t.Errorf("%s: enabled %v, listen %v", name, c.Enabled, c.Listen)
		}
	}
}

// Only NEXUS_SCHEDULER__ variables are the scheduler's: NEXUS_DB, NEXUS_LISTEN and the rest are
// the VM service's and are ignored.
func TestLoadEnvironmentPrefix(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("NEXUS_DB", "/elsewhere/vm.db")
	t.Setenv("NEXUS_LISTEN", "127.0.0.1:9600")
	t.Setenv("NEXUS_MACHINE__NAME", "wrong")
	t.Setenv("NEXUS_SCHEDULER__ENABLED", "true")
	t.Setenv("NEXUS_SCHEDULER__MACHINE__NAME", "box")
	t.Setenv("NEXUS_SCHEDULER__GPU_CLOCKS__SETTLE_SECONDS", "5")
	c, err := Load(writeFile(t, "scheduler:\n  machine: {name: file}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled || c.Machine.Name != "box" || c.GPUClocks.SettleSeconds != 5 {
		t.Errorf("enabled %v, machine %q, settle %d", c.Enabled, c.Machine.Name, c.GPUClocks.SettleSeconds)
	}
	if c.DB != filepath.Join(DataDir(), "nexus.db") || c.Listen[0] != "127.0.0.1:8377" {
		t.Errorf("db %q, listen %v: a VM variable reached the scheduler", c.DB, c.Listen)
	}
	if got := EnvKey("server.base_url"); got != "NEXUS_SCHEDULER__SERVER__BASE_URL" {
		t.Errorf("EnvKey: %s", got)
	}
}

// A scheduler key left at the top level is refused, naming it, instead of being read by no one.
func TestLoadRefusesSchedulerKeysAtTheTop(t *testing.T) {
	_, err := Load(writeFile(t, "listen: 127.0.0.1:9600\ntools: {echo: {argv: [echo]}}\nresults_root: /r\n"))
	if err == nil || !strings.Contains(err.Error(), "results_root, tools at the top level") || !strings.Contains(err.Error(), "under scheduler:") {
		t.Errorf("got %v", err)
	}
	if _, err := Load(writeFile(t, "scheduler: true\n")); err == nil || !strings.Contains(err.Error(), "must be a mapping") {
		t.Errorf("scheduler: true: %v", err)
	}
}

// A missing required key is named with its place in the file and its variable.
func TestMissingNamesTheSection(t *testing.T) {
	err := missing("server.base_url", "/c.yaml")
	if want := "config: server.base_url is not set (set it under scheduler: in /c.yaml, or as NEXUS_SCHEDULER__SERVER__BASE_URL)"; err.Error() != want {
		t.Errorf("got %q", err)
	}
}

// The starter file "config init" writes loads, has the scheduler on and keeps every key in
// the section.
func TestStarterIsOneSection(t *testing.T) {
	c, err := Load(writeFile(t, string(Starter)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled {
		t.Error("the starter does not turn the scheduler on")
	}
	for _, l := range strings.Split(string(Starter), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, " ") && l != "scheduler:" {
			t.Errorf("a top-level line in the starter: %q", l)
		}
	}
}
