package daemon

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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
