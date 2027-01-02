package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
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
	t.Setenv("NEXUS_SCHEDULER__URL", "")
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, nest(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	root := newRoot(t)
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
		OK        bool              `json:"ok"`
		Warnings  []string          `json:"warnings"`
		Paths     map[string]string `json:"paths"`
		Listen    string            `json:"listen"`
		ListenAll []string          `json:"listen_all"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, out)
	}
	if !got.OK || got.Warnings == nil || got.Listen != "127.0.0.1:8377" || strings.Join(got.ListenAll, " ") != "127.0.0.1:8377" {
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

// config check prints every listen address; the JSON keeps listen as the primary and adds listen_all.
func TestConfigCheckListsEveryListenAddress(t *testing.T) {
	doc := checkConfig + "listen: [192.0.2.10:8377, 127.0.0.1:8377]\n"
	out, err := runCheck(t, doc)
	if err != nil || !strings.Contains(out, "listening on 192.0.2.10:8377, 127.0.0.1:8377\n") {
		t.Fatalf("check: %v\n%s", err, out)
	}
	out, err = runCheck(t, doc, "--json")
	if err != nil {
		t.Fatalf("check --json: %v\n%s", err, out)
	}
	var got struct {
		Listen    string   `json:"listen"`
		ListenAll []string `json:"listen_all"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Listen != "192.0.2.10:8377" || strings.Join(got.ListenAll, " ") != "192.0.2.10:8377 127.0.0.1:8377" {
		t.Errorf("report = %+v", got)
	}
}

// daemon --listen takes one address and replaces the whole list.
func TestListenFlagReplacesTheList(t *testing.T) {
	cfg := &config.Config{Listen: []string{"192.0.2.10:8377", "127.0.0.1:8377"}}
	useListenFlag(cfg, "")
	if len(cfg.Listen) != 2 {
		t.Errorf("no flag changed the list: %v", cfg.Listen)
	}
	useListenFlag(cfg, "127.0.0.1:9000")
	if strings.Join(cfg.Listen, " ") != "127.0.0.1:9000" || cfg.PrimaryListen() != "127.0.0.1:9000" {
		t.Errorf("listen = %v", cfg.Listen)
	}
}

func TestConfigCheckOverlaysSQLiteDBConfig(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nexus.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sha := strings.Repeat("a", 64)
	if err := st.PutConfigSection(ctx, domain.ConfigSectionBaseline, json.RawMessage(`{"unit_sha256":"`+sha+`"}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutConfigTool(ctx, "echo", json.RawMessage(`{"argv":["/bin/echo"]}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutConfigEngine(ctx, "vllm", json.RawMessage(`{"image_name":"localhost/vllm-image","container_port":8000,"models_root_host":"/var/lib/models","publish":["127.0.0.1:8000:8000"]}`)); err != nil {
		t.Fatal(err)
	}
	// Keep st open to verify concurrent read-only access under WAL while daemon runs.
	defer func() { _ = st.Close() }()

	doc := "server: {base_url: \"http://127.0.0.1:8080\"}\n" +
		"results_root: /var/tmp/nexus-results\n" +
		"db: " + dbPath + "\n"

	out, err := runCheck(t, doc)
	if err != nil {
		t.Fatalf("config check with SQLite overlay failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ok: 1 tools allowlisted") {
		t.Errorf("expected overlaid tool count in output:\n%s", out)
	}
	if !strings.Contains(out, "loaded DB-backed config sections from the database:") {
		t.Errorf("expected SQLite overlay info line in output:\n%s", out)
	}

	jsonOut, err := runCheck(t, doc, "--json")
	if err != nil {
		t.Fatalf("config check --json with SQLite overlay failed: %v\n%s", err, jsonOut)
	}
	var got struct {
		OK   bool     `json:"ok"`
		Info []string `json:"info"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if !got.OK {
		t.Fatalf("expected ok=true, got %+v", got)
	}
	joined := strings.Join(got.Info, "\n")
	for _, want := range []string{"tools", "engines", "baseline"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected info to mention %q: %v", want, got.Info)
		}
	}
}

func TestConfigCheckStillFailsWithoutDBOrBaseline(t *testing.T) {
	doc := "server: {base_url: \"http://127.0.0.1:8080\"}\n" +
		"results_root: /var/tmp/nexus-results\n" +
		"db: \"\"\n"
	_, err := runCheck(t, doc)
	if err == nil || !strings.Contains(err.Error(), "baseline.unit_sha256 is not set") {
		t.Fatalf("expected missing baseline.unit_sha256 error, got %v", err)
	}
}
