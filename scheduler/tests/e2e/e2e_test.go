package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	for _, want := range []string{"job_format", "job_validate", "job_render", "job_submit", "job_list", "job_get", "job_cancel", "job_pause", "job_resume", "job_reprioritize", "job_move", "job_requeue",
		"engine_state_list", "engine_state_get", "engine_state_set", "engine_state_remove", "engine_state_verify", "engine_state_resolve", "state_list", "state_get", "state_set", "state_remove", "state_apply", "state_set_default",
		"queue_status", "queue_order", "queue_wait", "queue_pause", "queue_resume", "queue_reserve", "queue_unreserve", "disk_status", "resources_status", "usage_intervals", "usage_summary", "job_log", "job_files", "job_file_read", "job_engine_log"} {
		if !names[want] {
			t.Errorf("tool %s is missing", want)
		}
	}
	if len(tools) != 39 {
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
	// dry run, move, order and wait through MCP
	var p3 map[string]any
	must(t, json.Unmarshal([]byte(jobDoc("p3", ram16, 0)), &p3))
	if dry, _, isErr := m.Tool("job_submit", map[string]any{"job": p3, "dry_run": true}); isErr || dry["index"] != 3.0 || dry["after"] != "p1" ||
		dry["restart_before"] != true || dry["render"].(map[string]any)["sha256"] == "" {
		t.Errorf("dry run: %v", dry)
	}
	if _, text, isErr := m.Tool("job_get", map[string]any{"id": "p3"}); !isErr {
		t.Errorf("the dry run stored a job: %s", text)
	}
	m.Tool("job_submit", map[string]any{"job": p3})
	var p4 map[string]any
	must(t, json.Unmarshal([]byte(jobDoc("p4", `"baseline"`, 0)), &p4))
	m.Tool("job_submit", map[string]any{"job": p4})
	if _, text, isErr := m.Tool("job_move", map[string]any{"id": "p4", "to": "before", "ref": "p2"}); !isErr || !strings.Contains(text, "same priority") {
		t.Errorf("a move across priority levels: %s", text)
	}
	if j, _, isErr := m.Tool("job_move", map[string]any{"id": "p4", "to": "top"}); isErr || j["id"] != "p4" {
		t.Errorf("job_move: %v", j)
	}
	var ids []string
	o, _, _ := m.Tool("queue_order", nil)
	for _, raw := range o["jobs"].([]any) {
		ids = append(ids, raw.(map[string]any)["id"].(string))
	}
	if strings.Join(ids, " ") != "p2 p4 p1 p3" || o["jobs"].([]any)[3].(map[string]any)["restart_before"] != true {
		t.Errorf("queue_order: %v", o)
	}
	now, _, _ := m.Tool("queue_wait", map[string]any{})
	start := time.Now()
	if w, _, _ := m.Tool("queue_wait", map[string]any{"since": now["seq"], "wait_seconds": 1}); w["changed"] != false || time.Since(start) < 900*time.Millisecond {
		t.Errorf("queue_wait with nothing happening: %v after %v", w, time.Since(start))
	}
	if _, _, isErr := m.Tool("job_cancel", map[string]any{"id": "p3"}); isErr {
		t.Error("cancel p3")
	}
	if w, _, _ := m.Tool("queue_wait", map[string]any{"since": now["seq"], "wait_seconds": 20}); w["changed"] != true {
		t.Errorf("queue_wait after a cancel: %v", w)
	}
	if j, _, isErr := m.Tool("job_requeue", map[string]any{"id": "p3"}); isErr || j["id"] != "p3.r2" || j["attempt"] != 2.0 || j["retry_of"] != "p3" {
		t.Errorf("job_requeue: %v", j)
	}
	if _, text, isErr := m.Tool("job_requeue", map[string]any{"id": "p1"}); !isErr || !strings.Contains(text, "failed or cancelled") {
		t.Errorf("requeue of a pending job: %s", text)
	}
	m.Tool("job_cancel", map[string]any{"id": "p3.r2"})
	m.Tool("job_cancel", map[string]any{"id": "p4"})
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
	if q, _, _ := m.Tool("queue_status", nil); q["installed"] != "baseline" || q["counts"].(map[string]any)["cancelled"] != 4.0 || q["open_listen"] != false {
		t.Errorf("queue_status: %v", q)
	}
}

func TestKilledDaemonResumesTheJob(t *testing.T) {
	d := NewDaemonDirWith(t, "child") // steps as children: the path for a step that cannot be found again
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
	second := exec.Command(bin, "daemon", "--listen", freeAddr(t))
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
		{"NEXUS_SERVER__BASE_URL=http://test-machine:8080", "baseline.unit_sha256 is not set"},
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
	for _, addr := range []string{"0.0.0.0:8377", ":8377", "[::]:8377"} {
		if out, err := run([]string{"NEXUS_LISTEN=" + addr}, "config", "check"); err == nil || !strings.Contains(out, "every interface") {
			t.Errorf("listening on every interface (%s) was accepted: %s", addr, out)
		}
	}
	// a client with nothing but NEXUS_URL reaches the daemon
	bare := t.TempDir()
	remote := exec.Command(bin, "status")
	remote.Env = append(os.Environ(), "XDG_CONFIG_HOME="+bare, "XDG_DATA_HOME="+bare, "NEXUS_URL=http://"+d.addr+"/")
	if out, err := remote.CombinedOutput(); err != nil || !strings.Contains(string(out), `"installed"`) {
		t.Errorf("status through NEXUS_URL: %v %s", err, out)
	}
	// the client verbs say so when no daemon is there
	if out, err := run(nil, "--url", "http://"+freeAddr(t), "list"); err == nil || !strings.Contains(out, "not reachable") {
		t.Errorf("list without a daemon: %s", out)
	}
}

// The queue controls over REST and the CLI: a paused queue is reordered, the daemon is
// restarted, and the jobs then run in the order that was set.
func TestQueueControlsSurviveARestart(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, q := d.API("POST", "/v1/queue/pause", ""); code != 200 || q["paused"] != true {
		t.Fatalf("pause: %d %v", code, q)
	}
	for _, id := range []string{"a", "b", "c"} {
		if code, j := d.API("POST", "/v1/jobs", jobDoc(id, `"baseline"`, 5)); code != 201 || j["attempt"] != 1.0 {
			t.Fatalf("submit %s: %d %v", id, code, j)
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.API("POST", "/v1/jobs", jobDoc("v", ram16, 5))
	d.API("POST", "/v1/jobs", jobDoc("f", `"baseline"`, 1, "--exit", "3"))

	order := func() string {
		t.Helper()
		code, o := d.API("GET", "/v1/queue/order", "")
		if code != 200 {
			t.Fatalf("order: %d %v", code, o)
		}
		var ids []string
		for _, raw := range o["jobs"].([]any) {
			j := raw.(map[string]any)
			id := j["id"].(string)
			if j["restart_before"] == true {
				id = "R:" + id
			}
			ids = append(ids, id)
		}
		return strings.Join(ids, " ")
	}
	// the stopped baseline server needs no unit change for a, b and c; v does
	if got := order(); got != "a b c R:v R:f" {
		t.Errorf("order as submitted: %s", got)
	}
	if out, code := d.CLI("move", "c", "top"); code != 0 || !strings.Contains(out, "moved c") {
		t.Fatalf("move: %d %s", code, out)
	}
	if code, j := d.API("POST", "/v1/jobs/v/move", `{"to":"after","ref":"c"}`); code != 200 || j["id"] != "v" {
		t.Fatalf("move v: %d %v", code, j)
	}
	if out, code := d.CLI("move", "a", "before", "f"); code != 1 || !strings.Contains(out, "same priority") {
		t.Errorf("a move across levels: %d %s", code, out)
	}
	if code, _ := d.API("POST", "/v1/jobs/a/move", `{"to":"sideways"}`); code != 422 {
		t.Errorf("an unknown move target: %d", code)
	}
	const want = "c R:v R:a b f"
	if got := order(); got != want {
		t.Errorf("order after the moves: %s", got)
	}
	if out, code := d.CLI("order"); code != 0 || strings.Index(out, "c ") > strings.Index(out, "v ") || !strings.Contains(out, "R") {
		t.Errorf("order: %d %s", code, out)
	}

	file := filepath.Join(d.dir, "new.json")
	must(t, os.WriteFile(file, []byte(jobDoc("new", ram16, 5)), 0o600))
	if out, code := d.CLI("add", "--dry-run", file); code != 0 || !strings.Contains(out, "would be number 5 of 6") || !strings.Contains(out, "after b") ||
		!strings.Contains(out, "before f") || !strings.Contains(out, "--cache-ram-bytes 17179869184") {
		t.Errorf("dry run: %d %s", code, out)
	}
	if code, dry := d.API("POST", "/v1/jobs?dry_run=true", jobDoc("a", `"baseline"`, 50)); code != 200 || dry["index"] != 1.0 || dry["id_taken"] != true {
		t.Errorf("dry run of a taken id: %d %v", code, dry)
	}
	if code, _ := d.API("GET", "/v1/jobs/new", ""); code != 404 {
		t.Error("the dry run stored a job")
	}

	d.Stop()
	d.Start() // a new daemon over the same database
	if got := order(); got != want {
		t.Errorf("order after a restart of the daemon: %s", got)
	}

	// the change endpoint: nothing happens, then the resume ends a long poll
	_, c0 := d.API("GET", "/v1/changes", "")
	since := fmt.Sprintf("%.0f", c0["seq"])
	if _, c := d.API("GET", "/v1/changes?wait=1&since="+since, ""); c["changed"] != false {
		t.Errorf("a quiet queue reported a change: %v", c)
	}
	waited := make(chan map[string]any, 1)
	go func() {
		_, c := d.API("GET", "/v1/changes?wait=30&since="+since, "")
		waited <- c
	}()
	time.Sleep(300 * time.Millisecond)
	d.API("POST", "/v1/queue/resume", "")
	select {
	case c := <-waited:
		if c["changed"] != true {
			t.Errorf("the resume did not end the wait: %v", c)
		}
	case <-time.After(10 * time.Second):
		t.Error("the long poll did not return after a change")
	}

	d.WaitJob("f", "failed")
	var ran []string
	_, l := d.API("GET", "/v1/jobs?state=done,failed&limit=50", "")
	started := map[string]string{}
	for _, raw := range l["jobs"].([]any) {
		j := raw.(map[string]any)
		started[j["started_at"].(string)] = j["id"].(string)
		ran = append(ran, j["started_at"].(string))
	}
	sort.Strings(ran)
	for i, at := range ran {
		ran[i] = started[at]
	}
	if got := strings.Join(ran, " "); got != "c v a b f" {
		t.Errorf("run order: %s", got)
	}

	if out, code := d.CLI("requeue", "f"); code != 0 || !strings.Contains(out, "queued f.r2 (attempt 2, priority 1)") {
		t.Fatalf("requeue: %d %s", code, out)
	}
	if out, code := d.CLI("requeue", "c"); code != 1 || !strings.Contains(out, "failed or cancelled") {
		t.Errorf("requeue of a done job: %d %s", code, out)
	}
	r2 := d.WaitJob("f.r2", "failed")
	if r2["retry_of"] != "f" || r2["attempt"] != 2.0 {
		t.Errorf("f.r2: %v", r2)
	}
	_, fin := d.API("GET", "/v1/jobs?state=failed", "")
	first := fin["jobs"].([]any)[0].(map[string]any)
	if first["id"] != "f.r2" || first["exits"].([]any)[0] != 3.0 || first["seconds"] == nil && first["finished_at"] == nil {
		t.Errorf("finished list: %v", first)
	}
	q := d.WaitQueue("baseline restored and idle", baselineIdle)
	if q["seq"] == nil || q["open_listen"] != false {
		t.Errorf("queue: %v", q)
	}
	if out, code := d.CLI("wait", "--seconds", "0"); code != 0 || !strings.Contains(out, `"seq"`) {
		t.Errorf("wait: %d %s", code, out)
	}
}

// An address this machine does not have is waited for, not refused at once.
func TestListenWaitsForTheAddress(t *testing.T) {
	d := NewDaemonDir(t)
	cmd := exec.Command(bin, "daemon", "--listen", "192.0.2.1:8377") // TEST-NET-1: never assigned
	cmd.Env = append(d.env, "NEXUS_LISTEN_WAIT=2s")
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not up yet; waiting") || !strings.Contains(string(out), "listen on 192.0.2.1:8377") {
		t.Errorf("daemon on a missing address: %v\n%s", err, out)
	}
	if took := time.Since(start); took < 2*time.Second || took > 15*time.Second {
		t.Errorf("gave up after %v, want a little over 2s", took)
	}
}

// The API paths the web page uses, against the real daemon.
func TestPageAPIPaths(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	d.API("POST", "/v1/queue/pause", "")
	d.API("POST", "/v1/jobs", jobDoc("u1", ram16, 3))
	d.API("POST", "/v1/jobs", jobDoc("u2", `"baseline"`, 3))

	_, o := d.API("GET", "/v1/queue/order", "")
	first := o["jobs"].([]any)[0].(map[string]any)
	if first["id"] != "u2" || first["restart_before"] != false || o["jobs"].([]any)[1].(map[string]any)["restart_before"] != true {
		t.Errorf("order: %v", o) // the baseline job matches what is installed, so it goes first
	}
	second := o["jobs"].([]any)[1].(map[string]any)
	spec, _ := second["server_spec"].(map[string]any)
	flags, _ := spec["flags"].(map[string]any)
	if flags["--cache-ram-bytes"] != "17179869184" || second["owner"] != "e2e" || second["priority"] != 3.0 || second["steps"] != 1.0 {
		t.Errorf("a pending entry must carry its configuration: %v", second)
	}
	if first["server_spec"] != "baseline" {
		t.Errorf("baseline entry: %v", first["server_spec"])
	}
	if code, r := d.API("GET", "/v1/jobs/u1/render", ""); code != 200 || !strings.Contains(r["diff"].(string), "--cache-ram-bytes 17179869184") || r["sha256"] == r["baseline_sha256"] {
		t.Errorf("render of a stored job: %d %v", code, r)
	}
	if code, r := d.API("GET", "/v1/jobs/u2/render", ""); code != 200 || r["diff"] != "" {
		t.Errorf("render of a baseline job: %d %v", code, r)
	}
	if code, _ := d.API("GET", "/v1/jobs/nobody/render", ""); code != 404 {
		t.Errorf("render of an unknown job: %d", code)
	}
	if d.Machine("restarts") != "" {
		t.Error("looking at jobs touched the machine")
	}

	d.API("POST", "/v1/queue/resume", "")
	d.WaitJob("u1", "done")
	d.WaitJob("u2", "done")
	q := d.WaitQueue("baseline restored and idle", baselineIdle)
	if q["installed_image"] != "0.34.0" || q["paused"] != false || q["seq"] == nil {
		t.Errorf("queue state: %v", q)
	}
	_, f := d.API("GET", "/v1/jobs?state=done,failed,cancelled&limit=50", "")
	done := f["jobs"].([]any)[0].(map[string]any)
	if len(f["jobs"].([]any)) != 2 || done["finished_at"] == nil || done["exits"].([]any)[0] != 0.0 || done["steps_done"] != 1.0 || done["attempt"] != 1.0 {
		t.Errorf("finished list: %v", f)
	}

	// this binary is built without the page: it says so, and / still leads to /ui/
	resp, err := http.Get("http://" + d.addr + "/ui/health")
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Errorf("/ui/health without the page: %d", resp.StatusCode)
	}
	resp, err = http.Get("http://" + d.addr + "/")
	must(t, err)
	_ = resp.Body.Close()
	if resp.Request.URL.Path != "/ui/" {
		t.Errorf("/ led to %s", resp.Request.URL.Path)
	}
}

// A page left open always holds one long poll. The daemon must not wait for it when it
// is told to stop.
func TestShutdownEndsLongPolls(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	// wait until the daemon has settled after its start: a poll of one second sees no change
	var seq int64
	for i := 0; ; i++ {
		_, c := d.API("GET", fmt.Sprintf("/v1/changes?since=%d&wait=1", seq), "")
		seq = int64(c["seq"].(float64))
		if c["changed"] == false {
			break
		}
		if i > 20 {
			t.Fatalf("the queue never settled\n%s", d.Log())
		}
	}
	type answer struct {
		code int
		body map[string]any
		err  error
	}
	polls := make(chan answer, 2)
	for range 2 { // two tabs, each on its own connection
		go func() {
			client := &http.Client{Transport: &http.Transport{}, Timeout: 90 * time.Second}
			resp, err := client.Get(fmt.Sprintf("http://%s/v1/changes?since=%d&wait=60", d.addr, seq))
			if err != nil {
				polls <- answer{err: err}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			var body map[string]any
			err = json.NewDecoder(resp.Body).Decode(&body)
			polls <- answer{resp.StatusCode, body, err}
		}()
	}
	time.Sleep(500 * time.Millisecond) // both polls are waiting in the daemon now
	select {
	case a := <-polls:
		t.Fatalf("a poll answered before anything changed: %+v", a)
	default:
	}

	start := time.Now()
	d.Stop()
	took := time.Since(start)
	if took > 3*time.Second {
		t.Errorf("the daemon took %v to stop with long polls open\n%s", took, d.Log())
	}
	for range 2 {
		select {
		case a := <-polls:
			// the poll is answered ("nothing changed"), not cut off
			if a.err != nil || a.code != 200 || a.body["changed"] != false {
				t.Errorf("the open poll: %+v", a)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a long poll was still open after the daemon stopped")
		}
	}
	log := d.Log()
	if strings.Contains(log, "level=ERROR") || strings.Contains(log, "http shutdown") {
		t.Errorf("errors in the log of a clean stop:\n%s", log)
	}
	if !strings.Contains(log, "nexus daemon stopped") {
		t.Errorf("no clean stop in the log:\n%s", log)
	}
}

// A tool that writes progress.json shows in the queue state, the job and the MCP tools;
// a unit changed by someone else shows as that, and a paused daemon leaves it alone.
func TestProgressAndForeignUnitOverTheAPI(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	m := d.StartMCP()
	if code, _ := d.API("POST", "/v1/jobs", jobDoc("says", `"baseline"`, 5, "--spans", "40", "--sleep", "0.05", "--progress", "yes")); code != 201 {
		t.Fatalf("submit: %d", code)
	}
	d.API("POST", "/v1/jobs", jobDoc("silent", `"baseline"`, 0, "--spans", "10", "--sleep", "0.05"))

	q := d.WaitQueue("the tool's report", func(q map[string]any) bool {
		p, _ := q["progress"].(map[string]any)
		r, _ := p["report"].(map[string]any)
		return q["current_job"] == "says" && r != nil && r["done"].(float64) >= 5
	})
	p := q["progress"].(map[string]any)
	report := p["report"].(map[string]any)
	if report["total"] != 40.0 || report["unit"] != "spans" || p["step"] != 1.0 || p["fraction"].(float64) <= 0 {
		t.Errorf("progress: %v", p)
	}
	if s := fmt.Sprint(q); strings.Contains(s, "PRIVATE") {
		t.Errorf("free text in the queue state: %s", s)
	}
	run := q["run"].(map[string]any)
	if run["total"] != 2.0 || run["pending"] != 1.0 || run["fraction"].(float64) <= 0 || run["eta_seconds"] != nil {
		t.Errorf("run: %v", run)
	}
	if _, job := d.API("GET", "/v1/jobs/says", ""); job["progress"] == nil || job["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)["progress"] == nil {
		t.Errorf("the job carries its progress: %v", job["progress"])
	}
	if st, _, _ := m.Tool("queue_status", nil); st["progress"] == nil || st["run"] == nil {
		t.Errorf("queue_status: %v", st)
	}
	if job, _, _ := m.Tool("job_get", map[string]any{"id": "says"}); job["progress"] == nil {
		t.Errorf("job_get: %v", job["progress"])
	}
	out, code := d.CLI("status")
	if code != 0 || !strings.Contains(out, `"progress"`) || !strings.Contains(out, `"run"`) {
		t.Errorf("status: %d %s", code, out)
	}

	// the second job says nothing: a step, no fraction
	// the queue names the step before the job record has it running: wait for the record too
	q = d.WaitQueue("the silent job", func(q map[string]any) bool {
		p, _ := q["progress"].(map[string]any)
		return q["current_job"] == "silent" && q["current_step"] != "" && p["step"] == 1.0
	})
	if p := q["progress"].(map[string]any); p["fraction"] != nil || p["report"] != nil || p["step"] != 1.0 {
		t.Errorf("a silent tool: %v", p)
	}
	d.WaitJob("silent", "done")
	q = d.WaitQueue("an empty queue", func(q map[string]any) bool { return q["current_job"] == nil && baselineIdle(q) })
	if q["run"] != nil || q["progress"] != nil {
		t.Errorf("nothing to do, yet: %v %v", q["run"], q["progress"])
	}

	// someone else changes the unit while the queue is paused with a job waiting
	d.API("POST", "/v1/queue/pause", "")
	d.API("POST", "/v1/jobs", jobDoc("waits", ram16, 0))
	unit := filepath.Join(d.dir, "machine", "gufo.container")
	orig, err := os.ReadFile(unit)
	must(t, err)
	foreign := append(append([]byte{}, orig...), []byte("# changed by hand\n")...)
	must(t, os.WriteFile(unit, foreign, 0o600))
	q = d.WaitQueue("the changed unit is noticed", func(q map[string]any) bool { return q["installed"] == "foreign" })
	if len(q["installed_sha"].(string)) != 12 || q["installed_seen"] == nil || q["halted"] != nil {
		t.Errorf("foreign: %v", q)
	}
	time.Sleep(time.Second) // several rounds of the runner and of the check
	_, q = d.API("GET", "/v1/queue", "")
	now, _ := os.ReadFile(unit)
	if q["halted"] != nil || q["installed"] != "foreign" || string(now) != string(foreign) || q["counts"].(map[string]any)["pending"] != 1.0 {
		t.Errorf("a paused daemon only looks: %v", q)
	}
	if st, _, _ := m.Tool("queue_status", nil); st["installed"] != "foreign" {
		t.Errorf("queue_status: %v", st["installed"])
	}
	must(t, os.WriteFile(unit, orig, 0o600))
	d.WaitQueue("the unit is the baseline again", func(q map[string]any) bool { return q["installed"] == "baseline" })
	d.API("POST", "/v1/queue/resume", "")
	d.WaitJob("waits", "done")
}

func TestNotifyTestAndWaitingCount(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	out, code := d.CLI("notify", "test")
	if code != 0 || !strings.Contains(out, "delivered to topic") || !strings.Contains(out, "0 notifications waiting") {
		t.Errorf("notify test: %d %s", code, out)
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["notifications_waiting"] != 0.0 || q["notifications_cause"] != nil {
		t.Errorf("queue state: %v %v", q["notifications_waiting"], q["notifications_cause"])
	}
	if code, r := d.API("POST", "/v1/notify/test", ""); code != 200 || r["delivered"] != true || r["topic"] == "" {
		t.Errorf("POST /v1/notify/test: %d %v", code, r)
	}
}
