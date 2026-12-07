package e2e

import (
	"strings"
	"testing"
)

// pause-job --yield on a job that is paused holding its server releases the server: the
// baseline is restored and other jobs run, the job stays paused with server yield, and a
// resume brings its server back. A repeat changes nothing, over the command line, REST and MCP.
func TestReleaseTheServerOfAPausedJob(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	runningStep(t, d, "rl", "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	if out, code := d.CLI("pause-job", "rl"); code != 0 {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	d.WaitJob("rl", "paused")
	d.WaitQueue("the paused job holds the server", func(q map[string]any) bool { return q["held_by"] == "rl" })
	variant := d.Machine("gufo.container")

	out, code := d.CLI("pause-job", "rl", "--yield")
	if code != 0 || !strings.Contains(out, "releasing the server of paused job rl") {
		t.Fatalf("pause-job --yield: %d %s", code, out)
	}
	d.WaitQueue("baseline restored", func(q map[string]any) bool { return q["installed"] == "baseline" && q["held_by"] == nil })
	if d.Machine("gufo.container") == variant {
		t.Error("the variant is still installed after the release")
	}
	_, job := d.API("GET", "/v1/jobs/rl", "")
	pause, _ := job["run"].(map[string]any)["pause"].(map[string]any)
	if job["state"] != "paused" || pause["server"] != "yield" {
		t.Errorf("after the release: state %v, pause %v", job["state"], pause)
	}
	if n := titles(t, d); n["nexus job released its server rl"] != 1 {
		t.Errorf("release posts: %v", n)
	}

	// a repeat is a success that changes nothing, over the CLI, REST and MCP
	if out, code := d.CLI("pause-job", "rl", "--yield"); code != 0 || !strings.Contains(out, "nothing to release") {
		t.Errorf("repeat: %d %s", code, out)
	}
	if code, res := d.API("POST", "/v1/jobs/rl/pause?server=yield", ""); code != 200 || res["already"] != true {
		t.Errorf("repeat over REST: %d %v", code, res)
	}
	m := d.StartMCP()
	if r, text, isErr := m.Tool("job_pause", map[string]any{"id": "rl", "server": "yield"}); isErr || r["already"] != true {
		t.Errorf("repeat over MCP: %v %s", r, text)
	}
	// hold on a paused job is still refused, and the message says what is allowed
	if out, code := d.CLI("pause-job", "rl"); code == 0 || !strings.Contains(out, "can be released") {
		t.Errorf("hold on a paused job: %d %s", code, out)
	}

	// another job runs while it waits; then it resumes in its turn and finishes
	if code, res := d.API("POST", "/v1/jobs", jobDoc("ro", `{"flags":{"--cache-ram-bytes":"8589934592","--log-level":"debug"}}`, 0, "--spans", "2")); code != 201 {
		t.Fatalf("submit: %d %v", code, res)
	}
	d.WaitJob("ro", "done")
	restarts := d.Machine("restarts")
	if out, code := d.CLI("resume-job", "rl"); code != 0 || !strings.Contains(out, "waits for its turn") && !strings.Contains(out, "continues from its finished units") {
		t.Fatalf("resume-job: %d %s", code, out)
	}
	job = d.WaitJob("rl", "done", "failed", "cancelled")
	if job["state"] != "done" || step0(job)["resumes"] != 1.0 || len(job["spans"].([]any)) != 30 {
		t.Errorf("state %v, step resumes %v, spans %d\n%s", job["state"], step0(job)["resumes"], len(job["spans"].([]any)), d.Log())
	}
	d.WaitQueue("baseline", baselineIdle) // the baseline is restored after the job is done: read the restarts after it
	if got := strings.TrimPrefix(d.Machine("restarts"), restarts); len(strings.Fields(got)) < 2 {
		t.Errorf("restarts after the resume %q: the variant is installed again and the baseline restored", got)
	}
}
