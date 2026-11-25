package e2e

import (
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
