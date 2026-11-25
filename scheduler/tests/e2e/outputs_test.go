package e2e

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withOutputs(t *testing.T, d *Daemon, extra string) {
	t.Helper()
	path := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, append(b, "outputs:\n"+extra...), 0o600))
}

func doneJob(t *testing.T, d *Daemon, id string) (stepName, logFile string) {
	t.Helper()
	if code, out := d.API("POST", "/v1/jobs", jobDoc(id, ram16, 0, "--spans", "2")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob(id, "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("%s ended %v\n%s", id, job["state"], d.Log())
	}
	step := job["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)
	return step["name"].(string), step["log"].(string)
}

// Outputs are off by default: every endpoint and verb says so, and serves no text.
func TestOutputsAreOffByDefault(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	step, _ := doneJob(t, d, "o1")
	for _, p := range []string{"/v1/jobs/o1/steps/" + step + "/log", "/v1/jobs/o1/files", "/v1/jobs/o1/files/content?path=" + step + ".log"} {
		if code, out := d.API("GET", p, ""); code != 403 || !strings.Contains(out["detail"].(string), "disabled by config") {
			t.Errorf("%s: %d %v", p, code, out)
		}
	}
	for _, args := range [][]string{{"logs", "o1"}, {"logs", "o1", "-f"}, {"files", "o1"}, {"files", "o1", step + ".log"}} {
		out, code := d.CLI(args...)
		if code == 0 || !strings.Contains(out, "disabled by config") {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["outputs_enabled"] != false {
		t.Errorf("outputs_enabled: %v", q["outputs_enabled"])
	}
}

// With outputs.serve on, the verbs and the API read the step log and the result files, and
// refuse a path that leaves the job's directory; each read is in the daemon's log, without
// its content.
func TestOutputsServeLogsAndFiles(t *testing.T) {
	d := NewDaemonDir(t)
	withOutputs(t, d, "  serve: true\n")
	d.Start()
	step, logFile := doneJob(t, d, "o2")
	want, err := os.ReadFile(logFile)
	must(t, err)
	if len(want) == 0 {
		t.Fatal("the step wrote no log")
	}
	if out, code := d.CLI("logs", "o2"); code != 0 || out != string(want) {
		t.Errorf("logs: %d %q want %q", code, out, want)
	}
	if out, code := d.CLI("logs", "o2", step, "--tail", "1"); code != 0 || !strings.HasSuffix(string(want), out) || strings.Count(out, "\n") != 1 {
		t.Errorf("logs tail: %d %q", code, out)
	}
	if out, code := d.CLI("logs", "o2", "-f"); code != 0 || out != string(want) {
		t.Errorf("a followed log of a finished step: %d %q", code, out)
	}
	out, code := d.CLI("files", "o2")
	if code != 0 || !strings.Contains(out, step+".log") || !strings.Contains(out, step+"/") {
		t.Errorf("files: %d %s", code, out)
	}
	if out, code := d.CLI("files", "o2", step); code != 0 || !strings.Contains(out, "invocations") {
		t.Errorf("files in a step directory: %d %s", code, out)
	}
	if out, code := d.CLI("files", "o2", step+"/invocations"); code != 0 || out == "" {
		t.Errorf("a result file: %d %q", code, out)
	}
	out, code = d.CLI("files", "o2", step+"/invocations", "-o", filepath.Join(d.dir, "copy"))
	if b, _ := os.ReadFile(filepath.Join(d.dir, "copy")); code != 0 || len(b) == 0 {
		t.Errorf("-o: %d %q %s", code, b, out)
	}
	// the escapes
	must(t, os.WriteFile(filepath.Join(d.dir, "results", "secret.txt"), []byte("TOPSECRET"), 0o600))
	must(t, os.Symlink(filepath.Join(d.dir, "results", "secret.txt"), filepath.Join(d.dir, "results", "o2", "link")))
	for _, p := range []string{"../secret.txt", "/etc/passwd", "link", "../o2/" + step + ".log"} {
		out, code := d.CLI("files", "o2", p)
		if code == 0 || strings.Contains(out, "TOPSECRET") {
			t.Errorf("files %q: %d %s", p, code, out)
		}
	}
	if out, code := d.CLI("logs", "../o2", step); code == 0 {
		t.Errorf("a job id with a path: %s", out)
	}
	if code, _ := d.API("GET", "/v1/jobs/o2/files/content?path=link&raw=1", ""); code == 200 {
		t.Error("a link was read")
	}
	log := d.Log()
	if !strings.Contains(log, "output read") || !strings.Contains(log, "job=o2") || !strings.Contains(log, "path="+step+".log") {
		t.Errorf("the daemon's log has no audit line:\n%s", log)
	}
	if first := strings.SplitN(string(want), "\n", 2)[0]; first != "" && strings.Contains(log, first) {
		t.Errorf("the daemon's log holds output text %q", first)
	}
	if strings.Contains(log, "TOPSECRET") {
		t.Error("the log holds the secret")
	}
}

// The MCP tools read the same output, answer 'disabled by config' while the switch is off,
// and never return a file that is not text.
func TestOutputsMCPDisabled(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	step, _ := doneJob(t, d, "o3")
	m := d.StartMCP()
	for tool, args := range map[string]map[string]any{
		"job_log":       {"id": "o3"},
		"job_files":     {"id": "o3"},
		"job_file_read": {"id": "o3", "path": step + ".log"},
	} {
		if _, text, isErr := m.Tool(tool, args); !isErr || !strings.Contains(text, "disabled by config") {
			t.Errorf("%s: %v %s", tool, isErr, text)
		}
	}
}

func TestOutputsMCPServe(t *testing.T) {
	d := NewDaemonDir(t)
	withOutputs(t, d, "  serve: true\n  max_read_bytes: 40\n")
	d.Start()
	step, logFile := doneJob(t, d, "o4")
	want, err := os.ReadFile(logFile)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(d.dir, "results", "o4", "blob.bin"), []byte("a\x00b"), 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, "results", "secret.txt"), []byte("TOPSECRET"), 0o600))
	m := d.StartMCP()

	out, text, isErr := m.Tool("job_log", map[string]any{"id": "o4", "step": step})
	if isErr {
		t.Fatalf("job_log: %s", text)
	}
	got, _ := out["text"].(string)
	if !strings.HasPrefix(string(want), got) || len(got) > 40 || (len(want) > 40) != (out["truncated"] == true) {
		t.Errorf("job_log text %q of %q (%v)", got, want, out["truncated"])
	}
	if len(want) > 40 { // read on from next until the end
		var all strings.Builder
		all.WriteString(got)
		next := out["next"]
		for i := 0; i < 100 && out["truncated"] == true; i++ {
			out, _, _ = m.Tool("job_log", map[string]any{"id": "o4", "step": step, "offset": next})
			all.WriteString(out["text"].(string))
			next = out["next"]
		}
		if all.String() != string(want) {
			t.Errorf("reading on gave %q, want %q", all.String(), want)
		}
	}
	out, text, isErr = m.Tool("job_files", map[string]any{"id": "o4"})
	if isErr || !strings.Contains(text, step+".log") {
		t.Errorf("job_files: %v %s", isErr, text)
	}
	if _, text, isErr := m.Tool("job_file_read", map[string]any{"id": "o4", "path": "blob.bin"}); !isErr || !strings.Contains(text, "not text") {
		t.Errorf("a binary file: %v %s", isErr, text)
	}
	for _, p := range []string{"../secret.txt", "/etc/passwd", filepath.Join(d.dir, "results", "secret.txt")} {
		if _, text, isErr := m.Tool("job_file_read", map[string]any{"id": "o4", "path": p}); !isErr || strings.Contains(text, "TOPSECRET") {
			t.Errorf("job_file_read %q: %v %s", p, isErr, text)
		}
		if _, text, isErr := m.Tool("job_files", map[string]any{"id": "o4", "path": p}); !isErr || strings.Contains(text, "TOPSECRET") {
			t.Errorf("job_files %q: %v %s", p, isErr, text)
		}
	}
	if _, _, isErr := m.Tool("job_log", map[string]any{"id": "../o4", "step": step}); !isErr {
		t.Error("a job id with a path was accepted")
	}
	if _, text, isErr := m.Tool("job_log", map[string]any{"id": "o4", "step": "nope"}); !isErr || !strings.Contains(text, "no such") {
		t.Errorf("unknown step: %v %s", isErr, text)
	}
}

// The engine's journal is read, as a tail, only while the engine runs for that job.
func TestOutputsEngineLog(t *testing.T) {
	d := NewDaemonDir(t)
	withOutputs(t, d, "  serve: true\n  max_tail_lines: 3\n")
	d.Start()
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte("localhost/llamacpp-image:12d47ba-r2 "+strings.Repeat("7c", 32)+"\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "engine_log"), []byte("l1\nl2\nl3\nl4\nl5\n"), 0o600))
	const server = `{"engine":"llama-server","image_tag":"12d47ba-r2","flags":{"--model":"fam/model-Q4.gguf"},"memory_gib":100}`
	for _, id := range []string{"g1", "g2"} {
		if code, out := d.API("POST", "/v1/jobs", `{"id":"`+id+`","owner":"e2e","priority":5,"server":`+server+`,"steps":[{"tool":"fake","args":["exp1","--spans","8","--sleep","0.5"]}]}`); code != 201 {
			t.Fatalf("submit %s: %d %v", id, code, out)
		}
	}
	d.WaitQueue("the engine runs for g1", func(q map[string]any) bool {
		e, _ := q["engine"].(map[string]any)
		return e != nil && e["job"] == "g1" && e["healthy"] == true
	})
	get := func(path string) (int, string) {
		resp, err := http.Get("http://" + d.addr + path)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/v1/jobs/g1/engine-log?tail=2"); code != 200 || body != "l4\nl5\n" {
		t.Errorf("tail 2: %d %q", code, body)
	}
	if code, body := get("/v1/jobs/g1/engine-log?tail=50"); code != 200 || body != "l3\nl4\nl5\n" {
		t.Errorf("the tail is cut to max_tail_lines: %d %q", code, body)
	}
	if out, code := d.CLI("engine-logs", "g1", "--tail", "1"); code != 0 || out != "l5\n" {
		t.Errorf("engine-logs: %d %q", code, out)
	}
	if code, body := get("/v1/jobs/g2/engine-log"); code != 409 || !strings.Contains(body, "not running") {
		t.Errorf("a job whose engine does not run: %d %s", code, body)
	}
	if code, _ := get("/v1/jobs/nobody/engine-log"); code != 404 {
		t.Errorf("unknown job: %d", code)
	}
	if code, _ := get("/v1/jobs/..%2Fg1/engine-log"); code == 200 {
		t.Error("a job id with a path was accepted")
	}
	if _, text, isErr := d.StartMCP().Tool("job_engine_log", map[string]any{"id": "g1", "tail": 1}); isErr || !strings.Contains(text, "l5") {
		t.Errorf("job_engine_log: %v %s", isErr, text)
	}
	d.WaitJob("g1", "done", "failed")
	d.WaitJob("g2", "done", "failed")
	if code, _ := get("/v1/jobs/g1/engine-log"); code != 409 {
		t.Errorf("after the job ended: %d", code)
	}
	if log := d.Log(); strings.Contains(log, "l5") && strings.Contains(log, "kind=engine") && strings.Contains(log, "l4") {
		t.Errorf("the log holds the engine's text:\n%s", log)
	}
}

// With outputs off the engine log is disabled too.
func TestOutputsEngineLogDisabled(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("GET", "/v1/jobs/x/engine-log", ""); code != 403 || !strings.Contains(out["detail"].(string), "disabled by config") {
		t.Errorf("%d %v", code, out)
	}
	if out, code := d.CLI("engine-logs", "x"); code == 0 || !strings.Contains(out, "disabled by config") {
		t.Errorf("%d %s", code, out)
	}
	if _, text, isErr := d.StartMCP().Tool("job_engine_log", map[string]any{"id": "x"}); !isErr || !strings.Contains(text, "disabled by config") {
		t.Errorf("mcp: %v %s", isErr, text)
	}
}
