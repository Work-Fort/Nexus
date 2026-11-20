package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A tool that pauses by request file, through the command line: asked by file, a clean
// pause with the tool's own exit 75, and the forced path when the tool ignores the file.
func TestPauseByRequestFileEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	add := func(id string, extra string) {
		t.Helper()
		file := filepath.Join(d.dir, id+".json")
		must(t, os.WriteFile(file, []byte(`{"id":"`+id+`","owner":"e2e","steps":[{"tool":"multi","args":["exp1","--spans","40","--sleep","0.3","--progress","yes"`+extra+`]}]}`), 0o600))
		if out, code := d.CLI("add", file); code != 0 {
			t.Fatalf("add: %d %s", code, out)
		}
		d.WaitQueue(id+" reports progress", func(q map[string]any) bool {
			p, _ := q["progress"].(map[string]any)
			return q["current_job"] == id && q["current_state"] == "running" && p["report"] != nil
		})
	}
	step := func(job map[string]any) map[string]any {
		run, _ := job["run"].(map[string]any)
		steps, _ := run["steps"].([]any)
		s, _ := steps[0].(map[string]any)
		return s
	}

	add("asks", `,"--honour-pause"`)
	out, code := d.CLI("pause-job", "asks")
	if code != 0 || !strings.Contains(out, "is asked to finish the tasks that are running") {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	asks := d.WaitJob("asks", "paused")
	if s := step(asks); s["exit"] != float64(75) || s["outcome"] != "paused" || s["pause_forced"] != nil {
		t.Errorf("a clean pause: %v", s)
	}
	request := filepath.Join(d.dir, "results", "asks", "01-multi-exp1", "pause.request")
	if b, err := os.ReadFile(request); err != nil || !strings.Contains(string(b), `"reason":"pause-job"`) {
		t.Errorf("the request file: %q %v", b, err)
	}
	if out, code := d.CLI("resume-job", "asks"); code != 0 {
		t.Fatalf("resume-job: %d %s", code, out)
	}
	d.WaitQueue("asks runs again", func(q map[string]any) bool { return q["current_job"] == "asks" && q["current_state"] == "running" })
	if _, err := os.Stat(request); err == nil {
		t.Error("the stale request file is still there after the resume")
	}
	if out, code := d.CLI("cancel", "asks"); code != 0 {
		t.Fatalf("cancel: %d %s", code, out)
	}
	d.WaitJob("asks", "cancelled")

	// a tool that ignores the file: status says what is waited for; then the limit (3 s) forces it
	add("ignores", "")
	began := time.Now()
	if out, code := d.CLI("pause-job", "ignores"); code != 0 {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	d.WaitQueue("waiting for the tasks", func(q map[string]any) bool { return q["pausing"] == "tasks" && q["pausing_since"] != nil })
	if out, code := d.CLI("status"); code != 0 || !strings.Contains(out, `"pausing": "tasks"`) || !strings.Contains(out, `"pausing_since"`) || !strings.Contains(out, `"pausing_limit_seconds": 3`) {
		t.Errorf("status while waiting: %d\n%s", code, out)
	}
	ignores := d.WaitJob("ignores", "paused")
	if s := step(ignores); s["pause_forced"] != true || s["exit"] == float64(75) {
		t.Errorf("a forced pause: %v", s)
	}
	if waited := time.Since(began); waited < 2900*time.Millisecond {
		t.Errorf("forced after %v, before the limit", waited)
	}
	if out, code := d.CLI("cancel", "ignores"); code != 0 {
		t.Fatalf("cancel: %d %s", code, out)
	}
	d.WaitJob("ignores", "cancelled")
}
