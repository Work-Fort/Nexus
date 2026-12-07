package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// step returns the record of step 0 of a job.
func step0(job map[string]any) map[string]any {
	return job["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)
}

// runningStep submits a long job and waits until its step runs and has written spans.
func runningStep(t *testing.T, d *Daemon, id string, extra ...string) (pid int) {
	t.Helper()
	if code, out := d.API("POST", "/v1/jobs", jobDoc(id, ram16, 0, extra...)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/"+id, "")
		if spans, _ := job["spans"].([]any); len(spans) >= 2 && job["state"] == "running" {
			return int(step0(job)["pid"].(float64))
		}
		if time.Now().After(deadline) {
			t.Fatalf("the step never ran\n%s", d.Log())
		}
	}
}

func alive(pid int) bool { return pid > 1 && syscall.Kill(pid, 0) == nil }

// titles counts the notifications in the sink by title.
func titles(t *testing.T, d *Daemon) map[string]int {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl"))
	out := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var n struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		key := n.Title
		if strings.HasPrefix(n.Title, "nexus span ") { // one post per span: tell them apart
			var body map[string]any
			_ = json.Unmarshal([]byte(n.Body), &body)
			key += " " + body["span"].(string)
		}
		out[key]++
	}
	return out
}

func onceEach(t *testing.T, d *Daemon, wantSpans int) {
	t.Helper()
	spans := 0
	for title, n := range titles(t, d) {
		if n != 1 {
			t.Errorf("%q was posted %d times", title, n)
		}
		if strings.HasPrefix(title, "nexus span ") {
			spans++
		}
	}
	if spans != wantSpans {
		t.Errorf("%d span posts, want %d", spans, wantSpans)
	}
}

// A new version is deployed by restarting the daemon. The job in progress must not notice.
func TestDaemonRestartLeavesTheStepRunning(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "long", "--spans", "40", "--sleep", "0.1", "--progress", "yes")
	variant := d.Machine("gufo.container")
	restarts := d.Machine("restarts")

	start := time.Now()
	d.Stop() // SIGTERM, as "systemctl restart" sends
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the daemon took %v to stop", took)
	}
	if !alive(pid) {
		t.Fatalf("the step (pid %d) did not outlive the daemon\n%s", pid, d.Log())
	}
	if d.Machine("gufo.container") != variant || d.Machine("restarts") != restarts {
		t.Error("the stop touched the model server's unit")
	}
	if !strings.Contains(d.Log(), "step left running") || strings.Contains(d.Log(), "level=ERROR") {
		t.Errorf("the stop's log:\n%s", d.Log())
	}
	time.Sleep(700 * time.Millisecond) // the step works on with no daemon

	d.Start()
	_, job := d.API("GET", "/v1/jobs/long", "")
	if job["state"] != "running" || int(step0(job)["pid"].(float64)) != pid {
		t.Fatalf("after the restart: state %v, pid %v, want running and %d\n%s", job["state"], step0(job)["pid"], pid, d.Log())
	}
	if d.Machine("gufo.container") != variant || d.Machine("restarts") != restarts {
		t.Error("taking the step over touched the model server's unit")
	}
	job = d.WaitJob("long", "done", "failed")
	run := job["run"].(map[string]any)
	if job["state"] != "done" || run["resumes"] != nil || step0(job)["attached"] != 1.0 || len(job["spans"].([]any)) != 40 {
		t.Errorf("state %v, resumes %v, attached %v, spans %d\n%s", job["state"], run["resumes"], step0(job)["attached"], len(job["spans"].([]any)), d.Log())
	}
	inv, _ := os.ReadFile(filepath.Join(step0(job)["out"].(string), "invocations"))
	if n := strings.Count(string(inv), "\n"); n != 1 {
		t.Errorf("the tool was started %d times, want once", n)
	}
	d.WaitQueue("baseline restored", baselineIdle)
	onceEach(t, d, 40)
	if _, q := d.API("GET", "/v1/queue", ""); q["steps_detached"] != true || q["version"] == nil {
		t.Errorf("queue state: steps_detached %v, version %v", q["steps_detached"], q["version"])
	}
}

func TestStepEndsWhileTheDaemonIsDown(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "short", "--spans", "8", "--sleep", "0.15")
	d.Kill() // even a daemon that dies hard leaves the step alone
	for i := 0; i < 200 && alive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Fatal("the step did not end by itself")
	}
	d.Start()
	job := d.WaitJob("short", "done", "failed")
	run := job["run"].(map[string]any)
	if job["state"] != "done" || run["resumes"] != nil || len(job["spans"].([]any)) != 8 || step0(job)["exit"] != 0.0 {
		t.Errorf("state %v, resumes %v, spans %d, exit %v\n%s", job["state"], run["resumes"], len(job["spans"].([]any)), step0(job)["exit"], d.Log())
	}
	inv, _ := os.ReadFile(filepath.Join(step0(job)["out"].(string), "invocations"))
	if n := strings.Count(string(inv), "\n"); n != 1 {
		t.Errorf("the tool was started %d times, want once", n)
	}
	onceEach(t, d, 8)
}

func TestAnotherBuildTakesTheStepOver(t *testing.T) {
	// the "new version": the same source built with another version string
	other := filepath.Join(t.TempDir(), "nexus")
	cmd := exec.Command("go", "build", "-p", "2", "-ldflags", "-X github.com/Work-Fort/Nexus/cmd.Version=next-build", "-o", other, ".")
	cmd.Dir = filepath.Join("..", "..", "..") // the repository's root: its one nexus
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "across", "--spans", "30", "--sleep", "0.1")
	_, before := d.API("GET", "/v1/queue", "")
	d.Stop()
	d.bin = other
	d.Start()
	_, q := d.API("GET", "/v1/queue", "")
	if q["version"] != "next-build" || q["version"] == before["version"] {
		t.Errorf("version %v, before %v", q["version"], before["version"])
	}
	if out, code := d.CLI("version"); code != 0 || !strings.Contains(out, "nexus") {
		t.Errorf("version command: %d %s", code, out)
	}
	if _, job := d.API("GET", "/v1/jobs/across", ""); int(step0(job)["pid"].(float64)) != pid {
		t.Errorf("the new build did not take the step over: pid %v, want %d", step0(job)["pid"], pid)
	}
	job := d.WaitJob("across", "done", "failed")
	if job["state"] != "done" || job["run"].(map[string]any)["resumes"] != nil || len(job["spans"].([]any)) != 30 {
		t.Errorf("state %v, resumes %v, spans %d\n%s", job["state"], job["run"].(map[string]any)["resumes"], len(job["spans"].([]any)), d.Log())
	}
	onceEach(t, d, 30)
}

func TestCancelAndGuardAfterTheTakeOver(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "c1", "--spans", "400", "--sleep", "0.1")
	d.Stop()
	d.Start()
	asked := time.Now()
	if code, _ := d.API("POST", "/v1/jobs/c1/cancel", ""); code != 200 {
		t.Fatalf("cancel: %d", code)
	}
	job := d.WaitJob("c1", "cancelled")
	// the tool gets SIGTERM and ends at once; it is not left to the SIGKILL after the grace period
	if took := time.Since(asked); took > 6*time.Second {
		t.Errorf("the cancel took %v", took)
	}
	if step0(job)["outcome"] != "cancelled" {
		t.Errorf("outcome %v", step0(job)["outcome"])
	}
	for i := 0; i < 100 && alive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Error("the cancelled step still runs")
	}
	d.WaitQueue("baseline restored", baselineIdle)

	// the memory guard works on a step that was taken over
	pid = runningStep(t, d, "g1", "--spans", "400", "--sleep", "0.1")
	d.Stop()
	d.Start()
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "mem_available_gib"), []byte("1.5"), 0o600))
	job = d.WaitJob("g1", "failed")
	if job["error"] != "guard" || step0(job)["outcome"] != "guard" {
		t.Errorf("error %v, outcome %v", job["error"], step0(job)["outcome"])
	}
	for i := 0; i < 100 && alive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Error("the step the guard stopped still runs")
	}
	must(t, os.Remove(filepath.Join(d.dir, "machine", "mem_available_gib")))
	d.WaitQueue("baseline restored", baselineIdle)
}

func TestStopWithJobStopsTheStep(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	pid := runningStep(t, d, "w1", "--spans", "20", "--sleep", "0.1")
	out, code := d.CLI("daemon", "stop", "--with-job")
	if code != 0 || !strings.Contains(out, "stopped and the baseline restored") {
		t.Fatalf("daemon stop --with-job: %d %s", code, out)
	}
	for i := 0; i < 400 && alive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Fatalf("the step still runs after a stop with the job\n%s", d.Log())
	}
	d.Stop()
	base, _ := os.ReadFile(filepath.Join(testdata, "gufo.container"))
	if d.Machine("gufo.container") != string(base) {
		t.Error("the baseline was not restored by a stop with the job")
	}
	d.Start()
	job := d.WaitJob("w1", "done", "failed")
	if job["state"] != "done" || job["run"].(map[string]any)["resumes"] != 1.0 || len(job["spans"].([]any)) != 20 {
		t.Errorf("state %v, resumes %v, spans %d", job["state"], job["run"].(map[string]any)["resumes"], len(job["spans"].([]any)))
	}

	// "daemon stop" without the flag leaves a step alone, like SIGTERM
	pid = runningStep(t, d, "w2", "--spans", "20", "--sleep", "0.1")
	if out, code := d.CLI("daemon", "stop"); code != 0 || !strings.Contains(out, "left running") {
		t.Fatalf("daemon stop: %d %s", code, out)
	}
	time.Sleep(time.Second)
	if !alive(pid) {
		t.Fatal("a plain stop ended the step")
	}
	d.Stop()
	d.Start()
	if job := d.WaitJob("w2", "done", "failed"); job["state"] != "done" || job["run"].(map[string]any)["resumes"] != nil {
		t.Errorf("w2: %v %v", job["state"], job["run"].(map[string]any)["resumes"])
	}
}

// With systemd the step is a transient user unit, outside the daemon's control group.
func TestSystemdUnitStep(t *testing.T) {
	if out, _ := exec.Command("systemctl", "--user", "is-system-running").Output(); !strings.Contains("running degraded", strings.TrimSpace(string(out))) || len(out) == 0 {
		t.Skip("no systemd user manager here")
	}
	d := NewDaemonDirWith(t, "systemd")
	d.Start()
	id := "sd" + strings.ReplaceAll(filepath.Base(d.dir), "_", "")
	if len(id) > 30 {
		id = id[:30]
	}
	t.Cleanup(func() { _ = exec.Command("systemctl", "--user", "stop", "nexus-step-"+id+"-1-r0.service").Run() })
	pid := runningStep(t, d, id, "--spans", "40", "--sleep", "0.1")
	_, job := d.API("GET", "/v1/jobs/"+id, "")
	unit, _ := step0(job)["unit"].(string)
	if unit != "nexus-step-"+id+"-1-r0.service" {
		t.Fatalf("unit %q", unit)
	}
	active := func() string {
		out, _ := exec.Command("systemctl", "--user", "is-active", unit).Output()
		return strings.TrimSpace(string(out))
	}
	if active() != "active" {
		t.Fatalf("the unit is %q", active())
	}
	d.Stop()
	if active() != "active" || !alive(pid) {
		t.Fatalf("after the daemon stopped the unit is %q", active())
	}
	d.Start()
	job = d.WaitJob(id, "done", "failed")
	if job["state"] != "done" || job["run"].(map[string]any)["resumes"] != nil || len(job["spans"].([]any)) != 40 || step0(job)["attached"] != 1.0 {
		t.Errorf("state %v, resumes %v, spans %d, attached %v\n%s", job["state"], job["run"].(map[string]any)["resumes"], len(job["spans"].([]any)), step0(job)["attached"], d.Log())
	}
	onceEach(t, d, 40)

	// cancel stops the unit by name
	id2 := id + "b"
	t.Cleanup(func() { _ = exec.Command("systemctl", "--user", "stop", "nexus-step-"+id2+"-1-r0.service").Run() })
	runningStep(t, d, id2, "--spans", "400", "--sleep", "0.1")
	asked := time.Now()
	d.API("POST", "/v1/jobs/"+id2+"/cancel", "")
	d.WaitJob(id2, "cancelled")
	if took := time.Since(asked); took > 8*time.Second {
		t.Errorf("stopping the unit took %v: the tool should end on SIGTERM", took)
	}
	if out, _ := exec.Command("systemctl", "--user", "is-active", "nexus-step-"+id2+"-1-r0.service").Output(); strings.TrimSpace(string(out)) == "active" {
		t.Error("the cancelled unit is still active")
	}
}

// The page's build id can be replaced through the environment, for the page's tests; the
// daemon says so in its log when that is the case.
func TestUIBuildOverrideIsLogged(t *testing.T) {
	d := NewDaemonDir(t)
	d.env = append(d.env, "NEXUS_UI_BUILD=test-build-1")
	d.Start()
	_, q := d.API("GET", "/v1/queue", "")
	if !strings.Contains(d.Log(), "NEXUS_UI_BUILD is set") {
		t.Errorf("no warning in the log:\n%s", d.Log())
	}
	if ui := q["ui_build"]; ui != nil && ui != "test-build-1" {
		t.Errorf("ui_build %v", ui)
	}
}
