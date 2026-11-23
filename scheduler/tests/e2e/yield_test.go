package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tool that exits 75 (its yield_exits) on its first run and 0 on a rerun with the same
// --out: the step yields, another job runs, resume-job puts it back in line, and the step
// runs again with its results kept. Everything goes through the command line and the API.
func TestYieldAndResumeEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	doc := `{"id":"yj","owner":"e2e","priority":5,"server":` + ram16 + `,"steps":[` +
		`{"tool":"fake","args":["exp1","--spans","2"]},` +
		`{"tool":"yielder","args":["exp1","--spans","3","--sleep","0.1","--exit-first","75"]},` +
		`{"tool":"fake","args":["exp1","--spans","1"]}]}`
	if code, out := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if code, out := d.API("POST", "/v1/jobs", jobDoc("other", `"baseline"`, 1, "--spans", "2")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	yj := d.WaitJob("yj", "paused", "failed", "done")
	if yj["state"] != "paused" {
		t.Fatalf("yj is %v\n%s", yj["state"], d.Log())
	}
	steps := yj["run"].(map[string]any)["steps"].([]any)
	if len(steps) != 3 {
		t.Fatalf("steps: %v", steps)
	}
	s1 := steps[1].(map[string]any)
	if s1["outcome"] != "yielded" || s1["exit"] != 75.0 || s1["error"] != nil || s1["yield_reason"] != "tool_exit" || s1["yield_exit"] != 75.0 {
		t.Errorf("the yielded step: %v", s1)
	}
	if s2 := steps[2].(map[string]any); s2["outcome"] != nil {
		t.Errorf("a later step ran or was marked: %v", s2)
	}
	pause := yj["run"].(map[string]any)["pause"].(map[string]any)
	if pause["server"] != "yield" || pause["yield_reason"] != "tool_exit" || pause["yield_exit"] != 75.0 || yj["error"] != nil {
		t.Errorf("pause %v, error %v", pause, yj["error"])
	}
	other := d.WaitJob("other", "done")
	if other["state"] != "done" {
		t.Fatalf("other: %v", other["state"])
	}
	d.WaitQueue("baseline restored, yj waits", func(q map[string]any) bool {
		pj, _ := q["paused_jobs"].([]any)
		return baselineIdle(q) && q["held_by"] == nil && len(pj) == 1 && pj[0].(map[string]any)["yield_exit"] == 75.0
	})
	out := filepath.Join(d.dir, "results", "yj", "02-yielder-exp1")
	if b, _ := os.ReadFile(filepath.Join(out, "invocations")); strings.Count(string(b), "\n") != 1 {
		t.Errorf("the tool ran %q before the resume", b)
	}

	text, code := d.CLI("resume-job", "yj")
	if code != 0 || !strings.Contains(text, "step 02-yielder-exp1 runs again") || !strings.Contains(text, "waits for its turn") {
		t.Fatalf("resume-job: %d %s", code, text)
	}
	yj = d.WaitJob("yj", "done", "failed", "cancelled")
	if yj["state"] != "done" {
		t.Fatalf("after the resume yj is %v\n%s", yj["state"], d.Log())
	}
	s1 = yj["run"].(map[string]any)["steps"].([]any)[1].(map[string]any)
	if s1["outcome"] != "ok" || s1["exit"] != 0.0 || s1["resumes"] != 1.0 || s1["out"] != out {
		t.Errorf("the rerun step: %v", s1)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "invocations")); strings.Count(string(b), "\n") != 2 {
		t.Errorf("the tool ran %q in all", b)
	}
	if b, _ := os.ReadFile(filepath.Join(d.dir, "results", "yj", "01-fake-exp1", "invocations")); strings.Count(string(b), "\n") != 1 {
		t.Errorf("the finished first step ran again: %q", b)
	}
	if n := len(yj["spans"].([]any)); n != 6 {
		t.Errorf("%d spans, want 2 + 3 + 1", n)
	}
	d.WaitQueue("baseline restored", baselineIdle)
	n := titles(t, d)
	if n["nexus step yielded yj/02-yielder-exp1"] != 1 || n["nexus job resumed yj"] != 1 || n["nexus job paused yj"] != 0 || n["nexus job failed yj"] != 0 {
		t.Errorf("posts: %v", n)
	}
}

// What pause-job says: a held main job names the held lane and --yield; a background job
// says only that its slot is freed and the main lane goes on.
func TestPauseWordsEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	runningStep(t, d, "hold1", "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	out, code := d.CLI("pause-job", "hold1")
	if code != 0 || !strings.Contains(out, "the main lane is held; use --yield (pause-job --yield) to let other jobs run") {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	d.WaitJob("hold1", "paused")
	if out, code := d.CLI("cancel", "hold1"); code != 0 {
		t.Fatalf("cancel: %d %s", code, out)
	}
	d.WaitJob("hold1", "cancelled")

	bg := `{"id":"bg1","owner":"e2e","lane":"background","steps":[{"tool":"model_fetch","args":["exp1","--ignore-server","--spans","30","--sleep","0.2","--progress","yes"]}]}`
	if code, body := d.API("POST", "/v1/jobs", bg); code != 201 {
		t.Fatalf("submit: %d %v", code, body)
	}
	d.WaitQueue("bg1 reports progress", func(q map[string]any) bool {
		b, _ := q["background"].([]any)
		if len(b) != 1 {
			return false
		}
		p, _ := b[0].(map[string]any)["progress"].(map[string]any)
		return p["report"] != nil
	})
	out, code = d.CLI("pause-job", "bg1")
	if code != 0 || !strings.Contains(out, "this job's background slot is freed") || !strings.Contains(out, "the main lane continues") || strings.Contains(out, "no other job runs") {
		t.Fatalf("pause-job on a background job: %d %s", code, out)
	}
	d.WaitJob("bg1", "paused")
	_, q := d.API("GET", "/v1/queue", "")
	if q["held_by"] != nil {
		t.Errorf("a paused background job holds the queue: %v", q["held_by"])
	}
	if out, code := d.CLI("cancel", "bg1"); code != 0 {
		t.Fatalf("cancel: %d %s", code, out)
	}
}
