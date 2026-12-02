package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// afterJob is a job of the fake tool that waits for the given jobs.
func afterJob(id string, after ...string) string {
	return fmt.Sprintf(`{"id":%q,"owner":"e2e","start_after":["%s"],"steps":[{"tool":"fake","args":["exp1","--spans","1"]}]}`, id, strings.Join(after, `","`))
}

// A model fetch refused for disk space, and the job queued behind it that needs the model: the
// second never runs. It ends cancelled with dependency_failed, and so does a job that waits for
// it. A job behind a fetch that has room runs after it.
func TestStartAfterFailedFetchCancelsTheJobsBehindIt(t *testing.T) {
	d := diskDaemon(t, 500*gib, 180*gib)
	d.Start()
	d.waitDisk("the first reading", func(m map[string]any) bool { return m["read_at"] != nil })

	if code, out := d.API("POST", "/v1/jobs", diskStepJob("fetch", `{"volume":"cold","expect_gib":120}`)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if code, out := d.API("POST", "/v1/jobs", afterJob("bench", "fetch")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if code, out := d.API("POST", "/v1/jobs", afterJob("report", "bench")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if job := d.WaitJob("fetch", "done", "failed"); job["error"] != "disk_low" {
		t.Fatalf("fetch: %v", job)
	}
	for id, dep := range map[string]string{"bench": "job fetch ended failed", "report": "job bench ended cancelled"} {
		job := d.WaitJob(id, "cancelled", "done", "failed")
		if job["state"] != "cancelled" || job["error"] != "dependency_failed" {
			t.Fatalf("%s: %v", id, job)
		}
		if run := job["run"].(map[string]any); run["error_detail"] != dep {
			t.Errorf("%s error_detail %v, want %q", id, run["error_detail"], dep)
		}
	}
	d.WaitQueue("the baseline back", baselineIdle)
	_, bench := d.API("GET", "/v1/jobs/bench", "")
	deps, _ := bench["dependencies"].([]any)
	if len(deps) != 1 || deps[0].(map[string]any)["id"] != "fetch" || deps[0].(map[string]any)["state"] != "failed" {
		t.Errorf("dependencies: %v", bench["dependencies"])
	}

	// with room the fetch is done and the job behind it runs
	d.setFree(500*gib, 400*gib)
	d.API("POST", "/v1/jobs", diskStepJob("fetch2", `{"volume":"cold","expect_gib":120}`))
	d.API("POST", "/v1/jobs", afterJob("bench2", "fetch2"))
	if job := d.WaitJob("bench2", "done", "cancelled", "failed"); job["state"] != "done" {
		t.Errorf("bench2: %v", job)
	}

	// refused at submit: an unknown id, and the job itself
	if code, out := d.API("POST", "/v1/jobs", afterJob("x1", "nope")); (code != 422 && code != 400) || !strings.Contains(fmt.Sprint(out), "there is no job nope") {
		t.Errorf("unknown id: %d %v", code, out)
	}
	if code, out := d.API("POST", "/v1/jobs", afterJob("x2", "x2")); (code != 422 && code != 400) || !strings.Contains(fmt.Sprint(out), "cannot wait for itself") {
		t.Errorf("itself: %d %v", code, out)
	}
}
