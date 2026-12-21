package daemon

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestReloadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(listen, accept string) {
		t.Helper()
		body := "scheduler:\n  listen: [\"" + listen + "\"]\n  machine:\n    kind: fake\n    fake_root: " + dir + "\n  server:\n    base_url: http://127.0.0.1:8731\n  baseline:\n    unit_sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  results_root: " + dir + "\n  tools:\n    t1:\n      argv: [/bin/true]\n  peers:\n    accept_workers_from: [" + accept + "]\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("127.0.0.1:8377", "192.0.2.1")
	cur, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	accept, _ := domain.NewAllowlist([]string{"192.0.2.1"}, nil, nil, nil)
	var applied *domain.Policy
	r := &reloader{path: path, current: cur, accept: accept, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		apply: func(p *domain.Policy) { applied = p }}
	allowed := func(a string) bool {
		ok, _ := accept.Allowed(context.Background(), netip.MustParseAddr(a))
		return ok
	}

	write("127.0.0.1:9999", "192.0.2.5")
	res, err := r.reload(context.Background())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if applied == nil || res.AcceptWorkersFrom != 1 || !allowed("192.0.2.5") || allowed("192.0.2.1") {
		t.Fatalf("reload did not apply: %+v applied=%v", res, applied != nil)
	}
	if len(res.RestartRequiredChanges) == 0 || !strings.Contains(res.RestartRequiredChanges[0], "listen") {
		t.Errorf("a changed listen must be reported as restart-only: %v", res.RestartRequiredChanges)
	}

	// settings that a reload does not apply are reported
	body, _ := os.ReadFile(path)
	changed := strings.Replace(string(body), "  baseline:\n", "  memory:\n    capacity_gib: 64\n  baseline:\n    manage: false\n", 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = r.reload(context.Background())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	joined := strings.Join(res.RestartRequiredChanges, ";")
	for _, want := range []string{"baseline changed", "memory changed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q missing from restart-required: %v", want, res.RestartRequiredChanges)
		}
	}

	// malformed YAML: everything stays
	applied = nil
	if err := os.WriteFile(path, []byte("scheduler: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reload(context.Background()); err == nil {
		t.Fatal("malformed YAML must fail")
	}
	if applied != nil || !allowed("192.0.2.5") {
		t.Error("a failed reload must leave the policy and allowlist alone")
	}
}

// A reload that changes nothing reports nothing, even when the daemon was started with listen
// flags, its DB holds sections that differ from the file (baseline, builds, memory,
// gpu_clocks), and the DB overlay sets baseline.manage implicitly. A real change is reported.
func TestReloadNoChangeAfterOverridesAndOverlay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := "scheduler:\n  listen: [\"127.0.0.1:8377\"]\n  url: http://127.0.0.1:9100\n  machine:\n    kind: fake\n    name: node-a\n    fake_root: " + dir + "\n  results_root: " + dir + "\n" +
		"  auth:\n    mtls:\n      enabled: true\n      ca_file: " + dir + "/ca.pem\n      cert_file: " + dir + "/cert.pem\n      key_file: " + dir + "/key.pem\n" +
		"  memory:\n    capacity_gib: 64\n" +
		"  builds:\n    workspace_root: " + dir + "/ws\n    slots: 2\n    profiles:\n      p1:\n        repos: {r: \"https://git.example.org/r.git\"}\n        refs: ['^main$']\n        steps:\n          - {name: s, argv: [make]}\n        artifacts: [out]\n        memory_gib: 1\n" +
		"  gpu_clocks:\n    driver: fake\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	// the DB already holds sections edited after they were seeded
	for sec, raw := range map[string]string{
		domain.ConfigSectionMemory:    `{"capacity_gib":96,"reserved_gib":8}`,
		domain.ConfigSectionBuilds:    `{"workspace_root":"` + dir + `/ws","slots":3,"profiles":{"p1":{"repos":{"r":"https://git.example.org/r.git"},"refs":["^main$"],"steps":[{"name":"s","argv":["make"]}],"artifacts":["out"],"memory_gib":2}}}`,
		domain.ConfigSectionGPUClocks: `{"driver":"fake","settle_seconds":5}`,
	} {
		if err := st.PutConfigSection(ctx, sec, json.RawMessage(raw)); err != nil {
			t.Fatal(err)
		}
	}
	overrides := func(c *config.Config) {
		c.Listen = []string{"127.0.0.1:9100"}
		c.MTLSListen = []string{"127.0.0.1:9101"}
	}

	// start, as RunWithOptions does: load, flags, reconcile with the DB, validate
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	overrides(cfg)
	if _, _, err := config.ReconcileDB(ctx, st, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(path); err != nil {
		t.Fatalf("validate at start: %v", err)
	}
	accept, _ := domain.NewAllowlist(nil, nil, nil, nil)
	r := &reloader{path: path, accept: accept, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		apply: func(*domain.Policy) {}, overrides: overrides,
		overlay: func(ctx context.Context, c *config.Config) error {
			_, err := config.OverlayDB(ctx, st, c)
			return err
		}}
	r.current = r.applied(ctx, cfg)

	res, err := r.reload(ctx)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(res.RestartRequiredChanges) != 0 {
		t.Fatalf("a reload that changes nothing must report nothing: %v", res.RestartRequiredChanges)
	}

	// a listen change in the file is still overridden by the flag: nothing to restart for
	if err := os.WriteFile(path, []byte(strings.Replace(body, "127.0.0.1:8377", "127.0.0.1:8378", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err = r.reload(ctx); err != nil || len(res.RestartRequiredChanges) != 0 {
		t.Fatalf("a listen the flag overrides must not be reported: %v %v", res.RestartRequiredChanges, err)
	}

	// a real change in a DB-backed section is reported
	if err := st.PutConfigSection(ctx, domain.ConfigSectionMemory, json.RawMessage(`{"capacity_gib":128}`)); err != nil {
		t.Fatal(err)
	}
	if res, err = r.reload(ctx); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if strings.Join(res.RestartRequiredChanges, ";") != "memory changed: restart the daemon to apply" {
		t.Fatalf("only the changed memory section must be reported: %v", res.RestartRequiredChanges)
	}
}
