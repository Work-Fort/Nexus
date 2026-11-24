package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// withGuards adds time limits to the daemon's configuration, which a job without guards gets.
// It must be called before the daemon starts.
func withGuards(t *testing.T, d *Daemon, stepMin, jobMin float64) {
	t.Helper()
	path := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(path)
	must(t, err)
	extra := fmt.Sprintf("guards:\n  step_timeout_min: %g\n  job_timeout_min: %g\n", stepMin, jobMin)
	must(t, os.WriteFile(path, append(b, extra...), 0o600))
}

// A job's time limit counts the time it runs, not the time it is paused. With a budget of six
// seconds, a job paused for seven seconds is not timed out when it resumes: it finishes.
func TestPausedTimeDoesNotCountTowardTheJobLimit(t *testing.T) {
	d := NewDaemonDir(t)
	withGuards(t, d, 180, 0.1)
	d.Start()
	runningStep(t, d, "tl", "--spans", "12", "--sleep", "0.2")
	if out, code := d.CLI("pause-job", "tl", "--now"); code != 0 {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	d.WaitJob("tl", "paused")
	time.Sleep(7 * time.Second) // paused for longer than the whole budget
	if out, code := d.CLI("resume-job", "tl"); code != 0 {
		t.Fatalf("resume-job: %d %s", code, out)
	}
	job := d.WaitJob("tl", "done", "failed", "cancelled")
	if job["state"] != "done" || job["error"] != nil || job["run"].(map[string]any)["error_detail"] != nil {
		t.Errorf("state %v, error %v, detail %v\n%s", job["state"], job["error"], job["run"].(map[string]any)["error_detail"], d.Log())
	}
	if n := len(job["spans"].([]any)); n != 12 {
		t.Errorf("spans %d, want 12", n)
	}
}

// A job that really runs past its time limit is stopped, and its record says how long it ran.
func TestJobPastItsLimitIsStopped(t *testing.T) {
	d := NewDaemonDir(t)
	withGuards(t, d, 180, 0.1)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("tp", ram16, 0, "--spans", "1000", "--sleep", "0.2")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob("tp", "failed", "done")
	if job["state"] != "failed" || job["error"] != "timeout" {
		t.Fatalf("state %v, error %v\n%s", job["state"], job["error"], d.Log())
	}
	want := "job time limit 0.1 min reached (0 min running, not counting 0 min paused or waiting)"
	if detail := job["run"].(map[string]any)["error_detail"]; detail != want {
		t.Errorf("error detail %v, want %q", detail, want)
	}
}
