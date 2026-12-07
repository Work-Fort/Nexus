package e2e

import (
	"strings"
	"testing"
)

// The background lane over the API and the command line: a background job shows its lane in
// list, the queue reports the lane's slots, and the job never touches the model server.
func TestBackgroundLaneOverTheCommandLine(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	doc := `{"id":"bg1","owner":"e2e","lane":"background","steps":[{"tool":"model_fetch","args":["exp1","--spans","2","--ignore-server"]}]}`
	if code, body := d.API("POST", "/v1/jobs", doc); code != 200 && code != 201 {
		t.Fatalf("submit: %d %v", code, body)
	}
	job := d.WaitJob("bg1", "done", "failed", "cancelled")
	if job["state"] != "done" {
		t.Fatalf("background job: %v\n%s", job["state"], d.Log())
	}
	if spec := job["spec"].(map[string]any); spec["lane"] != "background" || spec["server"] != "any" {
		t.Errorf("spec: lane %v, server %v", spec["lane"], spec["server"])
	}
	if run := job["run"].(map[string]any); run["restarted"] == true {
		t.Errorf("a background job restarted the server: %v", run)
	}
	out, code := d.CLI("list")
	if code != 0 {
		t.Fatalf("list: %d %s", code, out)
	}
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], "LANE") {
		t.Errorf("list has no LANE column: %q", lines[0])
	}
	found := false
	for _, line := range lines {
		if strings.Contains(line, " bg1 ") && strings.Contains(line, "background") {
			found = true
		}
	}
	if !found {
		t.Errorf("list does not show bg1 in the background lane:\n%s", out)
	}
	_, q := d.API("GET", "/v1/queue", "")
	if q["background_slots"] != 1.0 {
		t.Errorf("queue background_slots: %v", q["background_slots"])
	}
}

// A background job submitted after a daemon restart that took a running main step over runs
// while that step is still running: the lane does not wait for the main job to end.
func TestBackgroundJobRunsWhileATakenOverStepRuns(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "long", "--spans", "40", "--sleep", "0.1", "--progress", "yes")
	d.Stop()
	if !alive(pid) {
		t.Fatalf("the step (pid %d) did not outlive the daemon\n%s", pid, d.Log())
	}
	d.Start()
	if _, job := d.API("GET", "/v1/jobs/long", ""); job["state"] != "running" || step0(job)["attached"] != 1.0 {
		t.Fatalf("after the restart: state %v, attached %v\n%s", job["state"], step0(job)["attached"], d.Log())
	}
	doc := `{"id":"bg2","owner":"e2e","lane":"background","steps":[{"tool":"model_fetch","args":["exp1","--spans","2","--ignore-server"]}]}`
	if code, body := d.API("POST", "/v1/jobs", doc); code != 200 && code != 201 {
		t.Fatalf("submit: %d %v", code, body)
	}
	bg := d.WaitJob("bg2", "done", "failed", "cancelled")
	if bg["state"] != "done" {
		t.Fatalf("background job: %v\n%s", bg["state"], d.Log())
	}
	if _, long := d.API("GET", "/v1/jobs/long", ""); long["state"] != "running" {
		t.Errorf("the main step had ended (%v) before the background job: they did not run together\n%s", long["state"], d.Log())
	}
	if job := d.WaitJob("long", "done", "failed", "cancelled"); job["state"] != "done" {
		t.Errorf("main job after the takeover: %v\n%s", job["state"], d.Log())
	}
}
