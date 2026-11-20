package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSubmitRunStatusOverRESTAndCLI(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pgid := d.PID()

	if code, h := d.API("GET", "/v1/health", ""); code != 200 || h["status"] != "healthy" {
		t.Fatalf("health: %d %v", code, h)
	}
	file := filepath.Join(d.dir, "job.json")
	must(t, os.WriteFile(file, []byte(jobDoc("ram16g", ram16, 10, "--spans", "3")), 0o600))
	if out, code := d.CLI("validate", file); code != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("validate: %d %s", code, out)
	}
	if out, code := d.CLI("render", file); code != 0 || !strings.Contains(out, "+100:   --cache-ram-bytes 17179869184") {
		t.Fatalf("render: %d %s", code, out)
	}
	if d.Machine("restarts") != "" {
		t.Error("render touched the machine")
	}
	hostile := filepath.Join(d.dir, "hostile.json")
	must(t, os.WriteFile(hostile, []byte(`{"owner":"e2e","server":{"flags":{"--a":"$(id)"}},"steps":[{"tool":"bash","args":["-c","id"]}]}`), 0o600))
	if out, code := d.CLI("add", hostile); code != 1 || !strings.Contains(out, "allowlist") || !strings.Contains(out, "bad value for --a") {
		t.Fatalf("a hostile job was not refused with its problems: %d %s", code, out)
	}
	if out, code := d.CLI("add", file); code != 0 || !strings.Contains(out, "queued ram16g (priority 10)") {
		t.Fatalf("add: %d %s", code, out)
	}
	if out, code := d.CLI("add", file); code != 1 || !strings.Contains(out, "never reused") {
		t.Fatalf("duplicate add: %d %s", code, out)
	}

	job := d.WaitJob("ram16g", "done", "failed", "cancelled")
	if job["state"] != "done" {
		t.Fatalf("job ended %v (%v)\n%s", job["state"], job["error"], d.Log())
	}
	run := job["run"].(map[string]any)
	step := run["steps"].([]any)[0].(map[string]any)
	if step["outcome"] != "ok" || step["exit"] != 0.0 || step["spans"] != 3.0 || run["restarted"] != true ||
		!strings.Contains(run["configured"].(string), "capacity_bytes=17179869184") || run["props"].(map[string]any)["total_slots"] != 4.0 {
		t.Errorf("run record: %v", run)
	}
	spans := job["spans"].([]any)
	if len(spans) != 3 || spans[0].(map[string]any)["data"].(map[string]any)["ttft_s"] != 1.235 {
		t.Errorf("spans: %v", spans)
	}
	q := d.WaitQueue("baseline restored and idle", baselineIdle)
	if q["counts"].(map[string]any)["done"] != 1.0 {
		t.Errorf("queue: %v", q)
	}
	if got := strings.Fields(d.Machine("restarts")); len(got) != 2 || got[1] != sha256Hex([]byte(d.Machine("gufo.container"))) {
		t.Errorf("restarts: %v (the variant, then the baseline)", got)
	}

	if out, code := d.CLI("status", "ram16g"); code != 0 || !strings.Contains(out, `"state": "done"`) {
		t.Errorf("status: %d %s", code, out)
	}
	if out, code := d.CLI("list", "--state", "done"); code != 0 || !strings.Contains(out, "ram16g") || !strings.Contains(out, "variant") || !strings.Contains(out, "1/1") {
		t.Errorf("list: %d %s", code, out)
	}
	if out, code := d.CLI("reprioritize", "ram16g", "5"); code != 1 || !strings.Contains(out, "not pending") {
		t.Errorf("reprioritize a finished job: %d %s", code, out)
	}
	if out, code := d.CLI("format"); code != 0 || !strings.Contains(out, `"priority_range"`) {
		t.Errorf("format: %d %s", code, out)
	}

	// The notifier's outbox delivers in the background: wait for the last post.
	var posts string
	for i := 0; i < 100 && !strings.Contains(posts, "nexus job done ram16g"); i++ {
		time.Sleep(50 * time.Millisecond)
		b, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl"))
		posts = string(b)
	}
	if strings.Count(posts, "nexus span ram16g/01-fake-exp1") != 3 || !strings.Contains(posts, "nexus job started ram16g") || !strings.Contains(posts, `"topic":"e2e-topic"`) {
		t.Errorf("posts:\n%s", posts)
	}

	time.Sleep(2 * time.Second) // let the daemon settle, then measure it idle
	t.Logf("idle daemon RSS: %d KiB (after one job)", rssKiB(d.PID()))
	log := d.Log()
	d.Stop()
	if strings.Contains(posts, "PRIVATE") || strings.Contains(log, "PRIVATE") {
		t.Error("free text from the experiment output reached the posts or the daemon log")
	}
	if !strings.Contains(log, "baseline verified") {
		t.Errorf("the log does not show the restore:\n%s", log)
	}
	// Leak check: the daemon's process group is empty.
	if err := syscall.Kill(-pgid, 0); err != syscall.ESRCH {
		t.Errorf("processes are left in the daemon's group: %v", err)
	}
}

func TestMCPBridge(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	m := d.StartMCP()

	list := m.Request("tools/list", map[string]any{})
	tools := list["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		names[tool["name"].(string)] = true
		if len(tool["description"].(string)) < 80 {
			t.Errorf("tool %s has a thin description", tool["name"])
		}
	}
	for _, want := range []string{"job_format", "job_validate", "job_render", "job_submit", "job_list", "job_get", "job_cancel", "job_reprioritize", "queue_status", "queue_pause", "queue_resume"} {
		if !names[want] {
			t.Errorf("tool %s is missing", want)
		}
	}
	if len(tools) != 11 {
		t.Errorf("%d tools", len(tools))
	}

	format, _, isErr := m.Tool("job_format", nil)
	if isErr || format["tools"].(map[string]any)["fake"] == nil || format["guard_defaults"].(map[string]any)["min_mem_available_gib"] != 6.0 {
		t.Fatalf("job_format: %v", format)
	}

	var good, hostile map[string]any
	must(t, json.Unmarshal([]byte(jobDoc("m1", ram16, 0, "--spans", "2")), &good))
	must(t, json.Unmarshal([]byte(`{"id":"evil","owner":"e2e","server":{"flags":{"--host":"0.0.0.0","--a":"x; id"}},"steps":[{"tool":"fake","args":["exp1","--out","/elsewhere"]},{"tool":"sh","args":[]}]}`), &hostile))
	for _, tool := range []string{"job_validate", "job_render", "job_submit"} {
		_, text, isErr := m.Tool(tool, map[string]any{"job": hostile})
		if !isErr || !strings.Contains(text, "--host may not be changed") || !strings.Contains(text, "--out is set by the queue") ||
			!strings.Contains(text, "allowlist") || !strings.Contains(text, "bad value for --a") {
			t.Errorf("%s accepted a hostile job, or did not list its problems: %s", tool, text)
		}
	}
	if _, text, isErr := m.Tool("job_submit", map[string]any{"job": "[Container]\nExec=sh"}); !isErr || !strings.Contains(text, "invalid job") {
		t.Errorf("a whole unit as the job: %s", text)
	}
	if _, text, isErr := m.Tool("job_get", map[string]any{"id": "evil"}); !isErr || text != "no such job" {
		t.Errorf("a rejected job was stored: %s", text)
	}

	if v, _, isErr := m.Tool("job_validate", map[string]any{"job": good}); isErr || v["valid"] != true {
		t.Errorf("job_validate: %v", v)
	}
	if r, _, isErr := m.Tool("job_render", map[string]any{"job": good}); isErr || !strings.Contains(r["diff"].(string), "--log-level debug") {
		t.Errorf("job_render: %v", r)
	}

	// submit -> run on the fake machine -> status -> results
	sub, _, isErr := m.Tool("job_submit", map[string]any{"job": good})
	if isErr || sub["id"] != "m1" || sub["priority"] != 0.0 {
		t.Fatalf("job_submit: %v", sub)
	}
	var job map[string]any
	var text string
	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		job, text, _ = m.Tool("job_get", map[string]any{"id": "m1"})
		if job["state"] == "done" || job["state"] == "failed" || time.Now().After(deadline) {
			break
		}
	}
	if job["state"] != "done" {
		t.Fatalf("m1 ended %v\n%s", job["state"], d.Log())
	}
	run := job["run"].(map[string]any)
	step := run["steps"].([]any)[0].(map[string]any)
	spans := job["spans"].([]any)
	if step["exit"] != 0.0 || run["results"] == nil || run["journal"] == nil || len(spans) != 2 ||
		spans[0].(map[string]any)["data"].(map[string]any)["tokens"] != 42.0 {
		t.Errorf("job_get results: %s", text)
	}
	if strings.Contains(text, "PRIVATE") || strings.Contains(text, "summary_text") {
		t.Error("free text from the experiment output reached an MCP result")
	}

	// pause, submit two, reprioritize, resume
	if q, _, _ := m.Tool("queue_pause", nil); q["paused"] != true {
		t.Errorf("queue_pause: %v", q)
	}
	for _, id := range []string{"p1", "p2"} {
		var doc map[string]any
		must(t, json.Unmarshal([]byte(jobDoc(id, `"baseline"`, 0, "--spans", "1", "--sleep", "0.3")), &doc))
		if _, text, isErr := m.Tool("job_submit", map[string]any{"job": doc}); isErr {
			t.Fatalf("submit %s: %s", id, text)
		}
	}
	time.Sleep(400 * time.Millisecond)
	if l, _, _ := m.Tool("job_list", map[string]any{"state": "pending", "owner": "e2e"}); l["total"] != 2.0 {
		t.Errorf("a paused queue ran jobs: %v", l)
	}
	if j, _, isErr := m.Tool("job_reprioritize", map[string]any{"id": "p2", "priority": 20}); isErr || j["priority"] != 20.0 {
		t.Errorf("job_reprioritize: %v", j)
	}
	if _, text, isErr := m.Tool("job_reprioritize", map[string]any{"id": "p2", "priority": 500}); !isErr || !strings.Contains(text, "-100 to 100") {
		t.Errorf("priority out of range: %s", text)
	}
	if _, text, isErr := m.Tool("job_reprioritize", map[string]any{"id": "m1", "priority": 1}); !isErr || !strings.Contains(text, "not pending") {
		t.Errorf("reprioritize a finished job: %s", text)
	}
	if l, _, _ := m.Tool("job_list", map[string]any{"state": "pending"}); l["jobs"].([]any)[0].(map[string]any)["id"] != "p2" {
		t.Errorf("the list does not show p2 first: %v", l)
	}
	if q, _, _ := m.Tool("queue_resume", nil); q["paused"] != false {
		t.Errorf("queue_resume: %v", q)
	}
	p1, p2 := d.WaitJob("p1", "done"), d.WaitJob("p2", "done")
	if p2["finished_at"].(string) > p1["started_at"].(string) {
		t.Errorf("p2 (priority 20) did not run before p1: p2 finished %v, p1 started %v", p2["finished_at"], p1["started_at"])
	}

	// cancel a running job
	var long map[string]any
	must(t, json.Unmarshal([]byte(jobDoc("c1", ram16, 0, "--spans", "50", "--sleep", "1")), &long))
	m.Tool("job_submit", map[string]any{"job": long})
	d.WaitJob("c1", "running")
	if j, _, isErr := m.Tool("job_cancel", map[string]any{"id": "c1"}); isErr || j["id"] != "c1" {
		t.Errorf("job_cancel: %v", j)
	}
	c1 := d.WaitJob("c1", "cancelled")
	if c1["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)["outcome"] != "cancelled" {
		t.Errorf("c1: %v", c1["run"])
	}
	if _, text, isErr := m.Tool("job_cancel", map[string]any{"id": "c1"}); !isErr || !strings.Contains(text, "already finished") {
		t.Errorf("cancel twice: %s", text)
	}
	d.WaitQueue("baseline restored after the cancel", baselineIdle)
	if q, _, _ := m.Tool("queue_status", nil); q["installed"] != "baseline" || q["counts"].(map[string]any)["cancelled"] != 1.0 {
		t.Errorf("queue_status: %v", q)
	}
}

func TestKilledDaemonResumesTheJob(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("k1", ram16, 0, "--spans", "4", "--sleep", "0.6")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	var job map[string]any
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job = d.API("GET", "/v1/jobs/k1", "")
		if spans, _ := job["spans"].([]any); len(spans) >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no span appeared\n%s", d.Log())
		}
	}
	toolPID := int(job["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)["pid"].(float64))
	d.Kill() // the daemon dies; the step's process lives on in its own group
	if toolPID <= 1 || syscall.Kill(toolPID, 0) != nil {
		t.Fatalf("expected the step process %d to outlive the daemon", toolPID)
	}
	variant := sha256Hex([]byte(d.Machine("gufo.container")))

	d.Start() // same database, same machine
	job = d.WaitJob("k1", "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("k1 ended %v (%v)\n%s", job["state"], job["error"], d.Log())
	}
	run := job["run"].(map[string]any)
	if run["resumes"] != 1.0 || len(job["spans"].([]any)) != 4 {
		t.Errorf("resumes %v, spans %d", run["resumes"], len(job["spans"].([]any)))
	}
	for i := 0; i < 50 && syscall.Kill(toolPID, 0) == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(toolPID, 0) == nil {
		t.Errorf("the left-over step process %d was not killed", toolPID)
	}
	inv, _ := os.ReadFile(filepath.Join(run["steps"].([]any)[0].(map[string]any)["out"].(string), "invocations"))
	if n := strings.Count(string(inv), "\n"); n != 2 {
		t.Errorf("the tool ran %d times, want 2 (once before the kill, once to resume)", n)
	}
	d.WaitQueue("baseline restored", baselineIdle)
	if got := strings.Fields(d.Machine("restarts")); len(got) != 2 || got[0] != variant {
		t.Errorf("restarts %v: the variant was still installed, so resuming needs no restart", got)
	}
}

func TestStartRefusals(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	// a second daemon on the same database
	second := exec.Command(bin, "daemon", "--addr", freeAddr(t))
	second.Env = d.env
	if out, err := second.CombinedOutput(); err == nil || !strings.Contains(string(out), "another nexus daemon") {
		t.Errorf("a second daemon started: %v %s", err, out)
	}

	// a fresh machine: config init, then the daemon names the first missing key
	fresh := t.TempDir()
	env := append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Join(fresh, "config"), "XDG_DATA_HOME="+filepath.Join(fresh, "data"))
	run := func(extra []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(env, extra...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(nil, "config", "init"); err != nil || !strings.Contains(out, "config.yaml") {
		t.Fatalf("config init: %v %s", err, out)
	}
	if out, err := run(nil, "config", "init"); err == nil {
		t.Errorf("config init overwrote a file: %s", out)
	}
	steps := []struct {
		env  string
		want string
	}{
		{"", "server.base_url is not set"},
		{"NEXUS_SERVER__BASE_URL=http://head.example.internal:8080", "baseline.unit_sha256 is not set"},
		{"NEXUS_BASELINE__UNIT_SHA256=" + strings.Repeat("0", 64), "results_root is not set"},
		{"NEXUS_RESULTS_ROOT=" + filepath.Join(fresh, "results"), "tools is not set"},
	}
	var extra []string
	for _, s := range steps {
		if s.env != "" {
			extra = append(extra, s.env)
		}
		if out, err := run(extra, "daemon"); err == nil || !strings.Contains(out, s.want) || !strings.Contains(out, "NEXUS_") {
			t.Errorf("want %q, got: %v %s", s.want, err, out)
		}
	}
	if out, err := run([]string{"NEXUS_LISTEN=0.0.0.0:7391"}, "config", "check"); err == nil || !strings.Contains(out, "loopback") {
		t.Errorf("a non-loopback listen address was accepted: %s", out)
	}
	// the client verbs say so when no daemon is there
	if out, err := run(nil, "--addr", freeAddr(t), "list"); err == nil || !strings.Contains(out, "not reachable") {
		t.Errorf("list without a daemon: %s", out)
	}
}
