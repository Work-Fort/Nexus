package e2e

import (
	"strings"
	"testing"
	"time"
)

// Job pause over the command line, the REST API and MCP, with steps that outlive the
// daemon: a paused job survives a daemon restart, and so does a pause that still waits.
func TestPauseAndResumeAJob(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "pj", "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	variant := d.Machine("gufo.container")
	out, code := d.CLI("pause-job", "pj")
	if code != 0 || !strings.Contains(out, "after the current unit") || !strings.Contains(out, "stays installed") {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	job := d.WaitJob("pj", "paused")
	if step0(job)["outcome"] != "paused" || alive(pid) {
		t.Errorf("outcome %v, the tool still runs: %v", step0(job)["outcome"], alive(pid))
	}
	done := step0(job)["progress"].(map[string]any)["done"].(float64)
	if n := float64(len(job["spans"].([]any))); n != done || done >= 30 {
		t.Errorf("paused with %v units done and %v spans: want a stop at a unit's end", done, n)
	}
	d.WaitQueue("the paused job is no longer the running one", func(q map[string]any) bool { return q["current_job"] == nil })
	_, q := d.API("GET", "/v1/queue", "")
	if q["held_by"] != "pj" || len(q["paused_jobs"].([]any)) != 1 {
		t.Errorf("queue state: held_by %v, paused_jobs %v", q["held_by"], q["paused_jobs"])
	}
	if out, code := d.CLI("pause-job", "pj"); code == 0 || !strings.Contains(out, "the job is not running a step or installing its server") {
		t.Errorf("pause of a paused job: %d %s", code, out)
	}

	d.Stop() // a new version is deployed while the job is paused
	if d.Machine("gufo.container") != variant {
		t.Error("the stop restored the baseline under a job that holds the server")
	}
	d.Start()
	if _, job := d.API("GET", "/v1/jobs/pj", ""); job["state"] != "paused" {
		t.Fatalf("after the restart the job is %v", job["state"])
	}
	restarts := d.Machine("restarts")
	out, code = d.CLI("resume-job", "pj")
	if code != 0 || !strings.Contains(out, "continues from its finished units") {
		t.Fatalf("resume-job: %d %s", code, out)
	}
	job = d.WaitJob("pj", "done", "failed", "cancelled")
	if job["state"] != "done" || step0(job)["resumes"] != 1.0 || job["run"].(map[string]any)["resumes"] != nil || len(job["spans"].([]any)) != 30 {
		t.Errorf("state %v, step resumes %v, job resumes %v, spans %d\n%s", job["state"], step0(job)["resumes"], job["run"].(map[string]any)["resumes"], len(job["spans"].([]any)), d.Log())
	}
	d.WaitQueue("baseline restored", baselineIdle)
	if got := strings.TrimPrefix(d.Machine("restarts"), restarts); len(strings.Fields(got)) != 1 {
		t.Errorf("restarts after the resume %q: only the restore of the baseline is expected", got)
	}
	onceEach(t, d, 30)
	if n := titles(t, d); n["nexus job paused pj"] != 1 || n["nexus job resumed pj"] != 1 {
		t.Errorf("pause and resume posts: %v", n)
	}

	// REST: pause at once and yield the server; then a refusal and a cancel
	pid = runningStep(t, d, "py", "--spans", "200", "--sleep", "0.2")
	code, res := d.API("POST", "/v1/jobs/py/pause?now=true&server=yield", "")
	if code != 200 || res["loses_unit"] != true || res["server"] != "yield" {
		t.Fatalf("pause now: %d %v", code, res)
	}
	d.WaitJob("py", "paused")
	d.WaitQueue("baseline restored for the yield", func(q map[string]any) bool { return q["installed"] == "baseline" && q["held_by"] == nil })
	if alive(pid) {
		t.Error("the tool still runs after a pause now")
	}
	if code, _ := d.API("POST", "/v1/jobs/py/pause?server=sideways", ""); code != 422 {
		t.Errorf("unknown server choice: %d", code)
	}
	if code, _ := d.API("POST", "/v1/jobs/pj/resume", ""); code != 409 {
		t.Errorf("resume of a finished job: %d", code)
	}
	d.API("POST", "/v1/jobs/py/cancel", "")
	if job := d.WaitJob("py", "cancelled"); step0(job)["outcome"] != "cancelled" {
		t.Errorf("outcome of the cancelled paused job: %v", step0(job)["outcome"])
	}
	d.WaitQueue("baseline", baselineIdle)

	// MCP, and a pause that is still waiting when the daemon is replaced
	m := d.StartMCP()
	pid = runningStep(t, d, "pm", "--spans", "40", "--sleep", "0.25", "--progress", "yes")
	if r, text, isErr := m.Tool("job_pause", map[string]any{"id": "pm"}); isErr || r["wait"] != "unit" {
		t.Fatalf("job_pause: %v %s", r, text)
	}
	if _, text, isErr := m.Tool("job_resume", map[string]any{"id": "pj"}); !isErr || !strings.Contains(text, "not paused") {
		t.Errorf("job_resume of a finished job: %s", text)
	}
	job = d.WaitJob("pm", "paused")
	if r, text, isErr := m.Tool("job_resume", map[string]any{"id": "pm"}); isErr || r["withdrawn"] != false {
		t.Fatalf("job_resume: %v %s", r, text)
	}
	d.WaitJob("pm", "running")
	time.Sleep(300 * time.Millisecond)
	if code, _ := d.API("POST", "/v1/jobs/pm/pause?now=true", ""); code != 200 {
		t.Fatalf("second pause: %d", code)
	}
	d.WaitJob("pm", "paused")
	d.API("POST", "/v1/jobs/pm/cancel", "")
	d.WaitJob("pm", "cancelled")
	d.WaitQueue("baseline", baselineIdle)
	_ = pid
}

func TestPauseWaitsAcrossADaemonRestart(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	// no progress file: the pause waits for the step to end, and the job has a second step
	doc := `{"id":"w2","owner":"e2e","priority":0,"server":` + ram16 + `,"steps":[
		{"tool":"fake","args":["exp1","--spans","12","--sleep","0.2"]},
		{"tool":"fake","args":["exp3","--spans","2","--sleep","0.1"]}]}`
	if code, out := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	d.WaitJob("w2", "running")
	for i := 0; i < 100; i++ {
		if _, job := d.API("GET", "/v1/jobs/w2", ""); step0(job)["pid"] != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	out, code := d.CLI("pause-job", "w2")
	if code != 0 || !strings.Contains(out, "at the next unit boundary if the tool reports progress") || !strings.Contains(out, "otherwise when the step ends") {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	d.WaitQueue("pausing shown", func(q map[string]any) bool { return q["pausing"] == "step" })
	d.Stop() // the request is stored; the step runs on
	d.Start()
	job := d.WaitJob("w2", "paused", "done", "failed")
	steps := job["run"].(map[string]any)["steps"].([]any)
	if job["state"] != "paused" || steps[0].(map[string]any)["outcome"] != "ok" || steps[0].(map[string]any)["attached"] != 1.0 || steps[1].(map[string]any)["outcome"] != nil {
		t.Fatalf("state %v, steps %v\n%s", job["state"], steps, d.Log())
	}
	if out, code := d.CLI("resume-job", "w2"); code != 0 || !strings.Contains(out, "with its next step") {
		t.Errorf("resume-job: %d %s", code, out)
	}
	if job := d.WaitJob("w2", "done", "failed"); job["state"] != "done" || len(job["spans"].([]any)) != 14 {
		t.Errorf("state %v, spans %d", job["state"], len(job["spans"].([]any)))
	}
	d.WaitQueue("baseline", baselineIdle)
}

// A job that waits for its turn to resume is reprioritised and moved over the command
// line, the REST API and MCP like a pending job, and the queue state counts it.
func TestReorderAJobThatWaitsToResume(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	runningStep(t, d, "ry", "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	if code, res := d.API("POST", "/v1/jobs/ry/pause?now=true&server=yield", ""); code != 200 {
		t.Fatalf("pause: %d %v", code, res)
	}
	d.WaitJob("ry", "paused")
	d.WaitQueue("baseline restored for the yield", func(q map[string]any) bool { return q["installed"] == "baseline" && q["held_by"] == nil })
	if code, res := d.API("POST", "/v1/queue/pause", ""); code != 200 {
		t.Fatalf("queue pause: %d %v", code, res)
	}
	for _, id := range []string{"n1", "n2"} {
		if code, out := d.API("POST", "/v1/jobs", jobDoc(id, ram16, 0, "--spans", "2")); code != 201 {
			t.Fatalf("submit: %d %v", code, out)
		}
	}
	if out, code := d.CLI("reprioritize", "ry", "5"); code == 0 || !strings.Contains(out, "waits for its turn to resume") {
		t.Errorf("reprioritize of a paused job with no resume request: %d %s", code, out)
	}
	if code, _ := d.API("POST", "/v1/jobs/ry/move", `{"to":"bottom"}`); code != 409 {
		t.Errorf("move of a paused job with no resume request: %d", code)
	}
	if out, code := d.CLI("resume-job", "ry"); code != 0 {
		t.Fatalf("resume-job: %d %s", code, out)
	}
	ids := func() string {
		_, o := d.API("GET", "/v1/queue/order", "")
		out := []string{}
		for _, j := range o["jobs"].([]any) {
			out = append(out, j.(map[string]any)["id"].(string))
		}
		return strings.Join(out, " ")
	}
	is := func(what, want string) {
		t.Helper()
		if got := ids(); got != want {
			t.Errorf("%s: order %q, want %q", what, got, want)
		}
	}
	is("at first", "ry n1 n2")
	_, q := d.API("GET", "/v1/queue", "")
	if q["resuming"] != 1.0 || q["counts"].(map[string]any)["pending"] != 2.0 {
		t.Errorf("queue state: resuming %v, counts %v", q["resuming"], q["counts"])
	}
	if out, code := d.CLI("move", "ry", "bottom"); code != 0 {
		t.Fatalf("move: %d %s", code, out)
	}
	is("moved over the command line", "n1 n2 ry")
	if code, res := d.API("POST", "/v1/jobs/ry/move", `{"to":"before","ref":"n2"}`); code != 200 {
		t.Fatalf("move over REST: %d %v", code, res)
	}
	is("moved over REST", "n1 ry n2")
	if code, res := d.API("PUT", "/v1/jobs/ry/priority", `{"priority":-4}`); code != 200 || res["state"] != "paused" || res["priority"] != -4.0 {
		t.Fatalf("priority over REST: %d %v", code, res)
	}
	is("behind new work", "n1 n2 ry")
	m := d.StartMCP()
	if _, text, isErr := m.Tool("job_reprioritize", map[string]any{"id": "ry", "priority": 8}); isErr {
		t.Fatalf("job_reprioritize: %s", text)
	}
	is("ahead over MCP", "ry n1 n2")
	if _, text, isErr := m.Tool("job_move", map[string]any{"id": "ry", "to": "top"}); isErr {
		t.Fatalf("job_move: %s", text)
	}
	if code, res := d.API("POST", "/v1/queue/resume", ""); code != 200 {
		t.Fatalf("queue resume: %d %v", code, res)
	}
	ry := d.WaitJob("ry", "done", "failed", "cancelled")
	n1 := d.WaitJob("n1", "done", "failed", "cancelled")
	d.WaitJob("n2", "done", "failed", "cancelled")
	if ry["state"] != "done" || ry["priority"] != 8.0 || step0(ry)["resumes"] != 1.0 {
		t.Errorf("ry: state %v, priority %v, resumes %v\n%s", ry["state"], ry["priority"], step0(ry)["resumes"], d.Log())
	}
	if ry["finished_at"].(string) > n1["started_at"].(string) {
		t.Errorf("ry finished %v after n1 started %v: it did not run first", ry["finished_at"], n1["started_at"])
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["resuming"] != nil {
		t.Errorf("resuming after the run: %v", q["resuming"])
	}
}

// While a graceful pause waits for the unit in flight, status says since when, which unit and how
// to stop it now, as JSON for a program and as a line for a person; both are gone once it is paused.
func TestPendingPauseIsShown(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	runningStep(t, d, "pw", "--spans", "30", "--sleep", "1.5", "--progress", "yes")
	if out, code := d.CLI("pause-job", "pw", "--yield"); code != 0 {
		t.Fatalf("pause-job: %d %s", code, out)
	}
	out, code := d.CLI("status", "pw")
	if code != 0 || !strings.Contains(out, "Pausing (yield) since ") || !strings.Contains(out, " · waiting for span ") || !strings.Contains(out, "use pause-job --now to stop it now") {
		t.Errorf("status of the job: %d %s", code, out)
	}
	if out, _ := d.CLI("status"); !strings.Contains(out, "Pausing (yield) since ") {
		t.Errorf("status of the queue: %s", out)
	}
	if out, _ := d.CLI("list"); !strings.Contains(out, "pw: Pausing (yield) since ") || !strings.Contains(out, " · waiting for span ") || strings.Contains(out, "use pause-job --now") {
		t.Errorf("list of the jobs: %s", out)
	}
	_, job := d.API("GET", "/v1/jobs/pw", "")
	p, _ := job["pause_pending"].(map[string]any)
	if p == nil || p["mode"] != "graceful" || p["server"] != "yield" || p["wait"] != "unit" || p["pause_requested_at"] == nil || p["current_task_started_at"] == nil || p["total"] != 30.0 {
		t.Errorf("job pause_pending: %v", job["pause_pending"])
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["pause_pending"] == nil {
		t.Error("queue state has no pause_pending")
	}
	d.WaitJob("pw", "paused")
	if _, job := d.API("GET", "/v1/jobs/pw", ""); job["pause_pending"] != nil {
		t.Errorf("pause_pending after the pause landed: %v", job["pause_pending"])
	}
	if out, _ := d.CLI("status", "pw"); strings.Contains(out, "Pausing (") {
		t.Errorf("status still says pausing: %s", out)
	}
}
