// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

// heldTCPAddr binds a free port and hands that listener to the daemon when it
// binds the address, so the port is never free in between.
func heldTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	var handed atomic.Bool
	real := bindTCP
	bindTCP = func(a string) (net.Listener, error) {
		if a == addr && handed.CompareAndSwap(false, true) {
			return ln, nil
		}
		return real(a)
	}
	t.Cleanup(func() {
		bindTCP = real
		if !handed.Load() {
			_ = ln.Close()
		}
	})
	return addr
}

// testWaitContext derives a context from parent that ends shortly before the
// test binary's -timeout, so a slow wait fails with a clear message instead of
// a panic. Without a test deadline it is bounded only by parent.
func testWaitContext(t *testing.T, parent context.Context) (context.Context, context.CancelFunc) {
	t.Helper()
	if dl, ok := t.Deadline(); ok {
		return context.WithDeadline(parent, dl.Add(-2*time.Second))
	}
	return context.WithCancel(parent)
}

// waitForJSON polls url until it answers 200 with a body that decodes into
// out. It stops when ctx ends or when the daemon exits early (daemonErr).
// A value received from daemonErr is pushed back so the caller can still read it.
func waitForJSON(ctx context.Context, client *http.Client, url string, daemonErr chan error, out any) error {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	var lastErr error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		switch {
		case err != nil:
			lastErr = err
		case resp.StatusCode != http.StatusOK:
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
			_ = resp.Body.Close()
		default:
			err = json.NewDecoder(resp.Body).Decode(out)
			_ = resp.Body.Close()
			if err == nil {
				return nil
			}
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last error: %v)", ctx.Err(), lastErr)
		case derr := <-daemonErr:
			daemonErr <- derr
			return fmt.Errorf("daemon exited before ready: %v", derr)
		case <-tick.C:
		}
	}
}

func TestWaitForJSONStopsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out struct{}
	// Nothing listens on this address; with a cancelled context the wait must
	// return at once rather than poll.
	err := waitForJSON(ctx, &http.Client{}, "http://"+freeTCPAddr(t)+"/", make(chan error, 1), &out)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestWaitForJSONStopsWhenDaemonExits(t *testing.T) {
	daemonErr := make(chan error, 1)
	daemonErr <- errors.New("boom")
	var out struct{}
	err := waitForJSON(context.Background(), &http.Client{}, "http://"+freeTCPAddr(t)+"/", daemonErr, &out)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want daemon exit error", err)
	}
	if got := <-daemonErr; got == nil || got.Error() != "boom" {
		t.Fatalf("daemon error not handed back: %v", got)
	}
}

func TestWaitForJSONDecodesReadyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"name":"node-a"}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var out struct{ Name string }
	if err := waitForJSON(ctx, srv.Client(), srv.URL, make(chan error, 1), &out); err != nil || out.Name != "node-a" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}

func TestDaemonPhase62Wiring(t *testing.T) {
	dir := t.TempDir()
	fakeRoot := filepath.Join(dir, "fake")
	_ = os.MkdirAll(fakeRoot, 0o755)
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(fakeRoot, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}

	// The daemon gets a listener the test already holds: a port picked and freed
	// beforehand can be taken by another test before the daemon binds it.
	addr := heldTCPAddr(t)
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
    lend_memory_gib: 16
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

	client := &http.Client{Timeout: time.Minute} // a hang guard only, not a timing claim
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

	// Wait for readiness under the test's own deadline, not a fixed budget: under
	// full-suite load startup can take well over a few seconds.
	waitCtx, waitCancel := testWaitContext(t, ctx)
	defer waitCancel()
	if err := waitForJSON(waitCtx, client, "http://"+addr+"/v1/node/status", errCh, &status); err != nil {
		cancel()
		t.Fatalf("waiting for /v1/node/status: %v", err)
	}

	if status.Name != "node-a" || !status.Consensus.Enabled || len(status.Schedule.Taints) != 1 || status.Schedule.Taints[0].Key != "rack" {
		t.Fatalf("unexpected live /v1/node/status: %+v", status)
	}

	// Verify /v1/node/lend works against the live wired daemon.
	resp, err := client.Post("http://"+addr+"/v1/node/lend", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("POST /v1/node/lend: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("daemon.Run exited with error: %v", err)
	}
}
