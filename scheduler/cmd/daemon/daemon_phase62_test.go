// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestDaemonPhase62Wiring(t *testing.T) {
	dir := t.TempDir()
	fakeRoot := filepath.Join(dir, "fake")
	_ = os.MkdirAll(fakeRoot, 0o755)
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(fakeRoot, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := freeTCPAddr(t)
	cfgYAML := fmt.Sprintf(`scheduler:
  listen: [%q]
  db: %q
  results_root: %q
  log_level: error
  machine:
    name: node-a
    kind: fake
    fake_root: %q
  server:
    base_url: "http://127.0.0.1:18080"
  baseline:
    unit_sha256: %q
  ntfy:
    sink_file: %q
  runner:
    step_launch: detached
  tools:
    echo:
      argv: ["/bin/echo"]
  cluster:
    ephemeral: false
    taints:
      - key: rack
        value: r1
        effect: PreferNoSchedule
    consensus:
      enabled: true
      node_id: node-a
      role: voter
      state_dir: %q
      tick_ms: 25
      peers:
        - id: node-a
          role: voter
          address: %q
  interactive:
    enabled: true
    total_memory_gib: 128
    total_cores: 32
    desktop_memory_gib: 32
    desktop_cores: 8
    away_borrow_memory_gib: 16
    cgroup_root: %q
    desktop_cgroup: user.slice
    slice_path: %q
  caches:
    gocache_dir: %q
    shared_checkout_dir: %q
  rdma:
    enabled: true
`,
		addr,
		filepath.Join(dir, "nexus.db"),
		filepath.Join(dir, "results"),
		fakeRoot,
		sha,
		filepath.Join(dir, "ntfy.log"),
		filepath.Join(dir, "raft"),
		"http://"+addr,
		filepath.Join(dir, "cgroup"),
		filepath.Join(dir, "nexus.slice"),
		filepath.Join(dir, "gocache"),
		filepath.Join(dir, "checkouts"),
	)

	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := cfg.Validate(cfgPath); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- Run(ctx, cfg, "test") }()

	client := &http.Client{Timeout: 2 * time.Second}
	var status struct {
		Name     string `json:"name"`
		Schedule struct {
			Taints []struct {
				Key string `json:"key"`
			} `json:"taints"`
		} `json:"schedule"`
		Consensus struct {
			Enabled bool `json:"enabled"`
		} `json:"consensus"`
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("http://" + addr + "/v1/node/status")
		if err == nil && resp.StatusCode == http.StatusOK {
			err = json.NewDecoder(resp.Body).Decode(&status)
			_ = resp.Body.Close()
			if err == nil {
				break
			}
		} else if resp != nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for /v1/node/status: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	if status.Name != "node-a" || !status.Consensus.Enabled || len(status.Schedule.Taints) != 1 || status.Schedule.Taints[0].Key != "rack" {
		t.Fatalf("unexpected live /v1/node/status: %+v", status)
	}

	// Verify /v1/node/away works against the live wired daemon.
	resp, err := client.Post("http://"+addr+"/v1/node/away", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("POST /v1/node/away: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("daemon.Run exited with error: %v", err)
	}
}
