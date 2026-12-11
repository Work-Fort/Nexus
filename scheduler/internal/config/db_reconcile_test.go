// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestMinimalBootstrapAndReconcileDB(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	yamlPath := t.TempDir() + "/config.yaml"
	rawYAML := `
scheduler:
  enabled: true
  listen: 127.0.0.1:8377
  results_root: /var/tmp/nexus-results
  ntfy:
    topic: nexus
  machine:
    name: node-min
`
	if err := os.WriteFile(yamlPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(yamlPath)
	if err != nil {
		t.Fatalf("Load minimal config: %v", err)
	}
	if err := cfg.ValidateBootstrap(yamlPath); err != nil {
		t.Fatalf("ValidateBootstrap minimal config: %v", err)
	}

	ctx := context.Background()
	seeded, overlaid, err := config.ReconcileDB(ctx, st, cfg, nil)
	if err != nil {
		t.Fatalf("ReconcileDB minimal: %v", err)
	}
	if len(seeded) != 0 || len(overlaid) != 0 {
		t.Fatalf("expected no seed/overlay, got seeded=%v overlaid=%v", seeded, overlaid)
	}
	if err := cfg.Validate(yamlPath); err != nil {
		t.Fatalf("Validate after minimal ReconcileDB: %v", err)
	}

	// Write a tool and gpu_clocks section into SQLite and reconcile again: DB overrides empty YAML
	if err := st.PutConfigTool(ctx, "bench", json.RawMessage(`{"argv":["/bin/echo"],"needs_server":false}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutConfigSection(ctx, domain.ConfigSectionGPUClocks, json.RawMessage(`{"driver":"external","external":{"helper":"/usr/lib/nexus/nexus-amdgpu-clocks"}}`)); err != nil {
		t.Fatal(err)
	}
	cfg2, err := config.Load(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	_, overlaid2, err := config.ReconcileDB(ctx, st, cfg2, nil)
	if err != nil {
		t.Fatalf("ReconcileDB overlay: %v", err)
	}
	if !strings.Contains(strings.Join(overlaid2, ","), "tools") || cfg2.Tools["bench"].Argv[0] != "/bin/echo" {
		t.Fatalf("DB tools overlay failed: overlaid=%v tools=%+v", overlaid2, cfg2.Tools)
	}
	if cfg2.GPUClocks.Driver != "external" || cfg2.GPUClocks.External.Sudo != "sudo" || cfg2.GPUClocks.VerifySeconds != 10 {
		t.Fatalf("DB gpu_clocks overlay failed: %+v", cfg2.GPUClocks)
	}
	if err := cfg2.Validate(yamlPath); err != nil {
		t.Fatalf("Validate after DB overlay: %v", err)
	}
}

func TestYAMLSeedToDBAndSnapshotValidation(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	yamlPath := t.TempDir() + "/config.yaml"
	rawYAML := `
scheduler:
  enabled: true
  listen: 127.0.0.1:8377
  results_root: /var/tmp/nexus-results
  ntfy:
    topic: nexus
  machine:
    name: node-seed
  server:
    base_url: http://127.0.0.1:8080
  baseline:
    manage: false
    unit_sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  tools:
    probe:
      argv: ["/usr/bin/env"]
      needs_server: false
  engines:
    llama:
      image_name: "ghcr.io/example/llama"
      models_root_host: /var/tmp/models
      container_models: /models
      container_port: 8080
      publish: ["127.0.0.1:8080:8080"]
`
	if err := os.WriteFile(yamlPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	seeded, _, err := config.ReconcileDB(context.Background(), st, cfg, nil)
	if err != nil {
		t.Fatalf("ReconcileDB seed: %v", err)
	}
	if len(seeded) < 2 {
		t.Fatalf("expected tools & engines seeded, got %v", seeded)
	}
	tools, err := st.ListConfigTools(context.Background())
	if err != nil || len(tools) != 1 {
		t.Fatalf("seeded tools = %v, %v", tools, err)
	}

	snap, err := config.SnapshotFromYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("SnapshotFromYAML: %v", err)
	}
	if len(snap.Tools) != 1 || len(snap.Engines) != 1 {
		t.Fatalf("SnapshotFromYAML unexpected: %+v", snap)
	}
	if err := config.ValidateSnapshot(cfg, snap); err != nil {
		t.Fatalf("ValidateSnapshot valid: %v", err)
	}
	snap.Tools["@bad"] = json.RawMessage(`{"argv":["/bin/true"]}`)
	if err := config.ValidateSnapshot(cfg, snap); err == nil {
		t.Fatal("expected ValidateSnapshot to reject @bad tool")
	}
}
