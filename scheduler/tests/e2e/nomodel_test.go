package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noModelServer replaces the daemon's configuration with one of a machine that runs no model
// server: baseline.manage false, no server block, no unit hash, no tool and no engine; only a
// memory block, builds (the profile "app" over a tiny repository) and a cluster member's role.
func noModelServer(t *testing.T) *Daemon {
	t.Helper()
	d := NewDaemonDir(t)
	bare := bareRepo(t, d.dir)
	script := filepath.Join(testdata, "fake_build.py")
	config := fmt.Sprintf(`listen: %s
baseline:
  manage: false
machine:
  kind: fake
  fake_root: %s
results_root: %s
ntfy:
  sink_file: %s
  topic: e2e-topic
runner:
  guard_poll: 100ms
  unit_check: 200ms
  idle_poll: 100ms
  shutdown_timeout: 30s
memory:
  capacity_gib: 64
  reserved_gib: 4
builds:
  workspace_root: %s
  slots: 2
  serve_artifacts: true
  profiles:
    app:
      repos: {demo: %q}
      refs: ['^main$']
      params:
        package: {values: [cli, server], default: cli}
      steps:
        - {name: compile, argv: [python3, -I, %s, compile, --write, "target/release/{package}", --size, "2048"]}
      artifacts: ["target/release/{package}"]
      memory_gib: 8
      timeout_min: 10
peers:
  accept_workers_from: [127.0.0.1]
  lease: {ttl_s: 10, heartbeat_s: 2}
cluster:
  role: member
`, d.addr, filepath.Join(d.dir, "machine"), filepath.Join(d.dir, "results"), filepath.Join(d.dir, "ntfy.jsonl"), filepath.Join(d.dir, "ws"), bare, script)
	must(t, os.WriteFile(filepath.Join(d.dir, "config", "nexus", "config.yaml"), []byte(config), 0o600))
	return d
}

// A machine without a model server: config check passes, the daemon starts and stays up, the
// queue, the format, the disk, MCP and status answer without a server or a tool, a build
// runs, a cluster job's hold is taken and released, and a job with steps is refused for want of
// a tool, saying so.
func TestNoModelServer(t *testing.T) {
	d := noModelServer(t)
	if out, code := d.CLI("config", "check"); code != 0 || !strings.Contains(out, "ok: 0 tools allowlisted") || !strings.Contains(out, "info: no model server") {
		t.Fatalf("config check: %d %s", code, out)
	}
	d.Start()
	q := d.WaitQueue("the queue answers", func(q map[string]any) bool { return q != nil })
	if q["halted"] != nil && q["halted"] != "" {
		t.Errorf("halted: %v\n%s", q["halted"], d.Log())
	}
	for _, path := range []string{"/v1/job-format", "/v1/disk", "/v1/claims", "/v1/health", "/v1/states", "/v1/usage", "/v1/engine-states", "/v1/peers"} {
		if code, body := d.API("GET", path, ""); code != 200 {
			t.Errorf("GET %s: %d %v", path, code, body)
		}
	}
	m := d.StartMCP()
	for _, tool := range []string{"job_format", "queue_status", "disk_status", "usage_summary", "job_list"} {
		if _, text, bad := m.Tool(tool, nil); bad {
			t.Errorf("MCP %s: %s", tool, text)
		}
	}
	if out, code := d.CLI("status"); code != 0 {
		t.Errorf("status: %d %s", code, out)
	}
	if out, code := d.CLI("format"); code != 0 {
		t.Errorf("format: %d %s", code, out)
	}
	if out, code := d.CLI("build", "app", "main", "--repo", "demo", "--id", "b1", "--owner", "e2e"); code != 0 {
		t.Fatalf("build: %d %s", code, out)
	}
	if b := d.WaitJob("b1", "done", "failed", "cancelled"); b["state"] != "done" {
		t.Fatalf("b1: %v %v\n%s", b["state"], b["error"], d.Log())
	}
	hold := `{"id":"cj.h","owner":"lease-head","steps":[],"server":"stopped","lease":{"holder":"head/cj","hold":true,"ttl_s":10}}`
	if code, body := d.API("POST", "/v1/worker/leases", hold); code != 201 && code != 200 {
		t.Fatalf("hold: %d %v", code, body)
	}
	d.WaitQueue("the hold runs", func(q map[string]any) bool { l, _ := q["lease"].(map[string]any); return l != nil && l["up"] == true })
	if code, body := d.API("DELETE", "/v1/worker/leases/cj.h", ""); code != 200 {
		t.Fatalf("release: %d %v", code, body)
	}
	if h := d.WaitJob("cj.h", "done", "failed", "cancelled"); h["state"] != "done" {
		t.Errorf("the hold: %v %v\n%s", h["state"], h["error"], d.Log())
	}
	code, body := d.API("POST", "/v1/jobs", `{"id":"j1","owner":"e2e","steps":[{"tool":"fake","args":["exp1"]}]}`)
	if code != 422 || !strings.Contains(fmt.Sprint(body), "allowlists no tool") {
		t.Errorf("a job with a step: %d %v", code, body)
	}
	if strings.Contains(d.Log(), "level=ERROR") {
		t.Errorf("errors in the log:\n%s", d.Log())
	}
}
