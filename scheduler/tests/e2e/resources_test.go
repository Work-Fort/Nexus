package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// resourceDaemon is a daemon with a resource "harness" (the fake machine's files stand for the
// host) and a tool "needy" that requires it.
func resourceDaemon(t *testing.T) *Daemon {
	t.Helper()
	d := NewDaemonDir(t)
	cfg := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	text := string(b)
	needy := "tools:\n  needy:\n    argv: [python3, -I, " + filepath.Join(testdata, "fake_tool.py") + `]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    requires: [harness]
`
	if !strings.Contains(text, "\n  tools:\n") {
		t.Fatal("no tools block in the test configuration")
	}
	text = strings.Replace(text, "\n  tools:\n", "\n"+indent(needy), 1)
	text += indent(`resources:
  harness:
    wake: [/opt/example-ctl, wake, harness]
    ready: [/opt/example-ctl, ready, harness]
    keepalive: [/opt/example-ctl, keepalive, harness]
    ready_timeout_min: 1
    poll_seconds: 5
    keepalive_minutes: 1
    yield_exits: [69]
`)
	must(t, os.WriteFile(cfg, []byte(text), 0o600))
	return d
}

func (d *Daemon) resources(t *testing.T) []map[string]any {
	t.Helper()
	resp, err := http.Get("http://" + d.addr + "/v1/resources")
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("GET /v1/resources: %v: %s", err, b)
	}
	return out
}

// A job whose tool requires a resource that is down: the daemon wakes it once, polls it, and
// the job runs once it is up. While it waits the job and /v1/resources say so, and the
// command line shows the same. The wait is not running time.
func TestResourceWakeAndWaitEndToEnd(t *testing.T) {
	d := resourceDaemon(t)
	rdir := filepath.Join(d.dir, "machine", "resources", "harness")
	must(t, os.MkdirAll(rdir, 0o700))
	must(t, os.WriteFile(filepath.Join(rdir, "ready_after"), []byte("2"), 0o600))
	d.Start()

	if rs := d.resources(t); len(rs) != 1 || rs[0]["name"] != "harness" || rs[0]["state"] != "unknown" {
		t.Fatalf("resources before any job: %v", rs)
	}
	doc := `{"id":"rj","owner":"e2e","priority":5,"server":"baseline","steps":[{"tool":"needy","args":["exp1","--spans","2"]}]}`
	if code, out := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	// while it waits: the job, the resource and the command line all say so
	var seen bool
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		rs := d.resources(t)
		if w, _ := rs[0]["waiting"].([]any); len(w) == 1 {
			seen = true
			if w[0].(map[string]any)["job"] != "rj" || rs[0]["state"] != "waking" {
				t.Errorf("waiting: %v state %v", w, rs[0]["state"])
			}
			break
		}
	}
	if !seen {
		t.Fatalf("the job never showed as waiting\n%s", d.Log())
	}
	if code, j := d.API("GET", "/v1/jobs/rj", ""); code != 200 || j["waiting_for"] != "harness" || j["waiting_since"] == nil {
		t.Errorf("job while waiting: %d waiting_for=%v since=%v", code, j["waiting_for"], j["waiting_since"])
	}
	text, code := d.CLI("resources")
	if code != 0 || !strings.Contains(text, "harness: waking") || !strings.Contains(text, "waiting: rj") || !strings.Contains(text, "since") {
		t.Errorf("nexus resources: %d\n%s", code, text)
	}
	if out, _ := d.CLI("list"); !strings.Contains(out, "harness") {
		t.Errorf("list does not name the resource the job waits for:\n%s", out)
	}

	rj := d.WaitJob("rj", "done", "failed", "cancelled")
	if rj["state"] != "done" {
		t.Fatalf("rj is %v: %v\n%s", rj["state"], rj["error"], d.Log())
	}
	if rj["waiting_for"] != nil {
		t.Errorf("a finished job still waits: %v", rj["waiting_for"])
	}
	run := rj["run"].(map[string]any)
	waits, _ := run["resource_waits"].([]any)
	if len(waits) != 1 {
		t.Fatalf("resource_waits: %v", run["resource_waits"])
	}
	w := waits[0].(map[string]any)
	if w["resource"] != "harness" || w["outcome"] != "ready" || w["wakes"] != 1.0 {
		t.Errorf("the wait: %v", w)
	}
	if secs, _ := w["seconds"].(float64); secs < 4 {
		t.Errorf("waited %v s, want about one poll of 5 s", w["seconds"])
	}
	if ran, _ := run["ran_seconds"].(float64); ran > 3 {
		t.Errorf("ran_seconds %v: the wait counted as running time", ran)
	}

	rs := d.resources(t)
	if rs[0]["state"] != "ready" || rs[0]["wakes"] != 1.0 {
		t.Errorf("resource after: state %v wakes %v", rs[0]["state"], rs[0]["wakes"])
	}
	if len(rs[0]["waiting"].([]any)) != 0 {
		t.Errorf("still waiting: %v", rs[0]["waiting"])
	}
	for _, key := range []string{"last_check", "last_wake"} {
		m, _ := rs[0][key].(map[string]any)
		if m == nil || m["result"] != "ok" {
			t.Errorf("%s: %v", key, rs[0][key])
		}
	}
	// no output of any command is kept or shown
	if b, _ := json.Marshal(rs); strings.Contains(string(b), "/opt/example-ctl") {
		t.Errorf("a command line is exposed: %s", b)
	}
	_, metrics := d.scrape(t)
	if !strings.Contains(metrics, `nexus_resource_ready{resource="harness"} 1`) || !strings.Contains(metrics, `nexus_resource_wakes_total{outcome="ok",resource="harness"} 1`) {
		t.Errorf("metrics:\n%s", strings.Join(metricLines(metrics, "nexus_resource"), "\n"))
	}
	if code, f := d.API("GET", "/v1/job-format", ""); code != 200 {
		t.Errorf("job-format: %d", code)
	} else if rr, _ := f["resources"].([]any); len(rr) != 1 {
		t.Errorf("job-format resources: %v", f["resources"])
	}
}
