package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A configuration that passes "config check", with db left empty.
var checkConfig = "server: {base_url: \"http://127.0.0.1:8080\"}\n" +
	"baseline: {unit_sha256: \"0000000000000000000000000000000000000000000000000000000000000000\"}\n" +
	"results_root: /var/tmp/nexus-results\n" +
	"db: \"\"\n" +
	"tools: {echo: {argv: [echo]}}\n"

func runCheck(t *testing.T, doc string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("NEXUS_URL", "")
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	root := NewRootCmd()
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"--config", cfg, "config", "check"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestConfigCheckPathLines(t *testing.T) {
	out, err := runCheck(t, checkConfig)
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ok: 1 tools allowlisted") {
		t.Errorf("the ok line changed: %q", out)
	}
	for _, want := range []string{"path db: ", "path db_wal: ", "path db_shm: ", "path results_root: /var/tmp/nexus-results", "path baseline_backup: ~/.local/share/nexus/gufo.container.baseline"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestConfigCheckJSON(t *testing.T) {
	out, err := runCheck(t, checkConfig, "--json")
	if err != nil {
		t.Fatalf("check --json: %v\n%s", err, out)
	}
	var got struct {
		OK       bool              `json:"ok"`
		Warnings []string          `json:"warnings"`
		Paths    map[string]string `json:"paths"`
		Listen   string            `json:"listen"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, out)
	}
	if !got.OK || got.Warnings == nil || got.Listen != "127.0.0.1:8377" {
		t.Errorf("report = %+v", got)
	}
	if !strings.HasSuffix(got.Paths["db"], filepath.Join("nexus", "nexus.db")) || got.Paths["db_wal"] != got.Paths["db"]+"-wal" {
		t.Errorf("empty db not resolved to the default: %v", got.Paths)
	}
	if got.Paths["results_root"] != "/var/tmp/nexus-results" {
		t.Errorf("results_root = %q", got.Paths["results_root"])
	}
	if strings.Contains(out, "ok:") || strings.Contains(out, "path db:") {
		t.Errorf("human lines mixed into JSON:\n%s", out)
	}
}

func TestConfigCheckCompilesValidationRules(t *testing.T) {
	good := checkConfig + "validation:\n  rules:\n    - {expr: \"job.priority <= 5\", message: \"too high\"}\n"
	if out, err := runCheck(t, good); err != nil {
		t.Fatalf("a good rule: %v\n%s", err, out)
	}
	bad := checkConfig + "validation:\n  rules:\n    - {expr: \"job.priority <= \", message: \"too high\"}\n"
	_, err := runCheck(t, bad)
	if err == nil || !strings.Contains(err.Error(), "validation.rules[0].expr: 1:") {
		t.Fatalf("a rule that does not compile must name the rule and the position: %v", err)
	}
	noMessage := checkConfig + "validation:\n  rules:\n    - {expr: \"true\"}\n"
	if _, err := runCheck(t, noMessage); err == nil || !strings.Contains(err.Error(), "message") {
		t.Fatalf("a rule without a message: %v", err)
	}
}
