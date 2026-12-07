package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bareRepo makes a tiny bare git repository with one commit on main under dir.
func bareRepo(t *testing.T, dir string) string {
	t.Helper()
	work, bare := filepath.Join(dir, "src-work"), filepath.Join(dir, "repo.git")
	git := func(cwd string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t",
			"GIT_COMMITTER_EMAIL=t@example.org", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(dir, "init", "-q", "-b", "main", work)
	must(t, os.WriteFile(filepath.Join(work, "README"), []byte("demo\n"), 0o600))
	git(work, "add", "-A")
	git(work, "commit", "-q", "-m", "first")
	git(dir, "clone", "-q", "--bare", work, bare)
	return bare
}

// buildDaemon is a daemon with a memory block (64 GiB, 4 reserved, Gufo's baseline 16) and
// builds: the profile "app" over a tiny bare repository, whose compile step waits while the
// file "hold" exists in the daemon's directory and then writes target/release/PACKAGE (2 KiB).
// The fake machine counts the workspace root as a RAM disk unless machine/not_ram exists.
func buildDaemon(t *testing.T, serve bool) *Daemon {
	t.Helper()
	d := NewDaemonDir(t)
	bare := bareRepo(t, d.dir)
	script := filepath.Join(testdata, "fake_build.py")
	d.AppendConfig(fmt.Sprintf(`memory:
  capacity_gib: 64
  reserved_gib: 4
  baseline_gib: 16
builds:
  workspace_root: %s
  slots: 2
  serve_artifacts: %t
  profiles:
    app:
      repos: {demo: %q}
      repo_patterns: ['^https://git\.example\.org/team/[a-z0-9-]+\.git$']
      refs: ['^main$']
      params:
        package: {values: [cli, server], default: cli}
      steps:
        - {name: compile, argv: [python3, -I, %s, compile, --hold-file, %s, --write, "target/release/{package}", --size, "2048"]}
        - {name: check, argv: [python3, -I, %s, check]}
      artifacts: ["target/release/{package}"]
      memory_gib: 24
      timeout_min: 10
`, filepath.Join(d.dir, "ws"), serve, bare, script, filepath.Join(d.dir, "hold"), script))
	return d
}

// stepOf returns a job's step record by name, or nil.
func stepOf(job map[string]any, name string) map[string]any {
	steps, _ := job["run"].(map[string]any)["steps"].([]any)
	for _, s := range steps {
		if m := s.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

// A build from the command line to its artifacts over the real binary: nexus build queues
// it, it fetches the commit into a workspace on the (fake) RAM disk, its compile step outlives
// a daemon restart and is taken over, its artifact is recorded with its sha256 and downloaded
// by nexus artifacts, a second build of the same repository reuses the kept workspace, and
// a quiet job waits for a running build and holds the next one while it runs.
func TestBuildEndToEnd(t *testing.T) {
	d := buildDaemon(t, true)
	hold := filepath.Join(d.dir, "hold")
	must(t, os.WriteFile(hold, nil, 0o600))
	d.Start()

	if out, code := d.CLI("build", "app", "main", "--repo", "demo", "--param", "package=server", "--id", "b1", "--owner", "e2e"); code != 0 || !strings.Contains(out, "queued build b1") {
		t.Fatalf("build: %d %s", code, out)
	}
	var pid int
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/b1", "")
		if s := stepOf(job, "02-compile"); s != nil && s["pid"] != nil && job["state"] == "running" {
			pid = int(s["pid"].(float64))
			break
		}
		if time.Now().After(deadline) || job["state"] == "failed" {
			t.Fatalf("the compile step never ran: %v %v\n%s", job["state"], job["error"], d.Log())
		}
	}
	q := d.WaitQueue("one build running", func(q map[string]any) bool { b, _ := q["builds"].([]any); return len(b) == 1 })
	if m, _ := q["memory"].(map[string]any); m == nil || m["builds_gib"] != 24.0 || m["usable_gib"] != 60.0 {
		t.Errorf("memory claims while the build runs: %v", q["memory"])
	}

	// the daemon restarts; the build's step goes on and is taken over
	d.Stop()
	if !alive(pid) {
		t.Fatalf("the compile step (pid %d) did not outlive the daemon\n%s", pid, d.Log())
	}
	d.Start()
	// the build lane takes the step over on its first pass, which may come just after the start
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/b1", "")
		if job["state"] == "running" && stepOf(job, "02-compile")["attached"] == 1.0 {
			break
		}
		if time.Now().After(deadline) || job["state"] != "running" {
			t.Fatalf("after the restart: state %v, step %v\n%s", job["state"], stepOf(job, "02-compile"), d.Log())
		}
	}

	// a quiet job waits for the running build
	quietHold := filepath.Join(d.dir, "quiet-hold")
	must(t, os.WriteFile(quietHold, nil, 0o600))
	doc := `{"id":"q1","owner":"e2e","quiet":true,"server":"baseline","steps":[{"tool":"model_fetch","args":["exp1","--spans","1","--ignore-server","--hold",` + fmt.Sprintf("%q", quietHold) + `]}]}`
	if code, body := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit q1: %d %v", code, body)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/q1", "")
		if job["hold"] == "waiting for quiet: 1 build running" {
			break
		}
		if time.Now().After(deadline) || job["state"] != "pending" {
			t.Fatalf("q1 did not wait for the build: %v %v\n%s", job["state"], job["hold"], d.Log())
		}
	}

	must(t, os.Remove(hold))
	b1 := d.WaitJob("b1", "done", "failed", "cancelled")
	if b1["state"] != "done" {
		t.Fatalf("b1: %v %v\n%s", b1["state"], b1["error"], d.Log())
	}
	run := b1["run"].(map[string]any)["build"].(map[string]any)
	commit, _ := run["commit"].(string)
	if len(commit) != 40 || run["reused"] == true || run["workspace"] != "app--demo" {
		t.Errorf("b1's build record: %v", run)
	}
	arts, _ := run["artifacts"].([]any)
	if len(arts) != 1 {
		t.Fatalf("b1's artifacts: %v", run["artifacts"])
	}
	art := arts[0].(map[string]any)
	if art["name"] != "target/release/server" || art["bytes"] != 2048.0 {
		t.Errorf("b1's artifact: %v", art)
	}

	// the quiet job runs now; a build queued meanwhile is held for it
	d.WaitJob("q1", "running")
	if out, code := d.CLI("build", "app", "main", "--repo", "demo", "--id", "b2", "--owner", "e2e"); code != 0 {
		t.Fatalf("build b2: %d %s", code, out)
	}
	d.WaitQueue("builds held for q1", func(q map[string]any) bool { return q["builds_held"] == "quiet job q1" })
	if out, _ := d.CLI("status"); !strings.Contains(out, "quiet job q1") {
		t.Errorf("status does not say the builds are held:\n%s", out)
	}
	must(t, os.Remove(quietHold))
	q1 := d.WaitJob("q1", "done", "failed", "cancelled")
	b2 := d.WaitJob("b2", "done", "failed", "cancelled")
	if q1["state"] != "done" || b2["state"] != "done" {
		t.Fatalf("q1 %v, b2 %v %v\n%s", q1["state"], b2["state"], b2["error"], d.Log())
	}
	if q1End, b2Start := q1["finished_at"].(string), b2["started_at"].(string); b2Start < q1End {
		t.Errorf("b2 started at %s, before the quiet job ended at %s", b2Start, q1End)
	}
	if r := b2["run"].(map[string]any)["build"].(map[string]any); r["reused"] != true || r["workspace"] != "app--demo" {
		t.Errorf("b2 did not reuse the kept workspace: %v", r)
	}

	// the artifacts over the command line: listed, then downloaded and checked
	if out, code := d.CLI("artifacts", "b1"); code != 0 || !strings.Contains(out, "target/release/server") || !strings.Contains(out, art["sha256"].(string)) {
		t.Errorf("artifacts b1: %d %s", code, out)
	}
	dl := filepath.Join(d.dir, "dl")
	if out, code := d.CLI("artifacts", "b1", "-o", dl); code != 0 || !strings.Contains(out, "sha256 ok") {
		t.Fatalf("artifacts -o: %d %s", code, out)
	}
	got, err := os.ReadFile(filepath.Join(dl, "target", "release", "server"))
	must(t, err)
	if sum := sha256.Sum256(got); len(got) != 2048 || hex.EncodeToString(sum[:]) != art["sha256"] {
		t.Errorf("the downloaded artifact: %d bytes, sha256 %x, want 2048 and %v", len(got), sum, art["sha256"])
	}
	if out, code := d.CLI("status", "b1"); code != 0 || !strings.Contains(out, "Build: app of demo at main") || !strings.Contains(out, commit) {
		t.Errorf("status b1: %d %s", code, out)
	}
	// ntfy carries numbers and ids, never an artifact's name or the repository's location
	if sink, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl")); !strings.Contains(string(sink), "b1") || strings.Contains(string(sink), "target/release") || strings.Contains(string(sink), "repo.git") {
		t.Errorf("the notices of the builds:\n%s", sink)
	}
	if !strings.Contains(d.Log(), "output read") {
		t.Errorf("the artifact reads are not in the log")
	}
}

// What a build refuses over the command line and the API: a URL that is not https or ssh, an
// option for git in the ref, a parameter value the profile does not allow, and a workspace
// root that is not a RAM disk (the build fails, nothing runs); with serve_artifacts off the
// artifacts are not served.
func TestBuildRefusalsEndToEnd(t *testing.T) {
	d := buildDaemon(t, false)
	d.Start()
	for _, args := range [][]string{
		{"build", "app", "main", "--url", "ext::sh -c touch% /tmp/pwned"},
		{"build", "app", "main", "--url", "file:///etc"},
		{"build", "app", "main", "--url", "-uhttps://git.example.org/team/app.git"},
		{"build", "app", "main", "--url", "https://git.example.org/other/app.git"},
		{"build", "app", "main", "--repo", "demo", "--param", "package=$(id)"},
		{"build", "app", "main", "--repo", "elsewhere"},
	} {
		if out, code := d.CLI(args...); code == 0 {
			t.Errorf("%v was queued: %s", args, out)
		}
	}
	// an option for git as the ref ("--" would make the command line read it as a flag of its own)
	for _, ref := range []string{"--upload-pack=touch", "main;id", "../main"} {
		doc := fmt.Sprintf(`{"owner":"e2e","build":{"profile":"app","repo":"demo","ref":%q}}`, ref)
		if code, body := d.API("POST", "/v1/jobs", doc); code < 400 {
			t.Errorf("ref %q was queued: %d %v", ref, code, body)
		}
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["counts"].(map[string]any)["pending"] != nil && q["counts"].(map[string]any)["pending"] != 0.0 {
		t.Errorf("a refused build is in the queue: %v", q["counts"])
	}

	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "not_ram"), nil, 0o600))
	if out, code := d.CLI("build", "app", "main", "--repo", "demo", "--id", "notram", "--owner", "e2e"); code != 0 {
		t.Fatalf("build: %d %s", code, out)
	}
	job := d.WaitJob("notram", "done", "failed", "cancelled")
	if job["state"] != "failed" || job["error"] != "workspace_not_ram" {
		t.Errorf("a build on a root that is not a RAM disk: %v %v", job["state"], job["error"])
	}
	if out, code := d.CLI("artifacts", "notram"); code == 0 || !strings.Contains(out, "serve_artifacts") {
		t.Errorf("artifacts with serve_artifacts off: %d %s", code, out)
	}
}

// nexus build --place and add --place over two daemons: the one running a build has less
// room in its builds pool, so the build goes to the other, and the client says where and why.
func TestPlaceEndToEnd(t *testing.T) {
	busy, idle := buildDaemon(t, false), buildDaemon(t, false)
	hold := filepath.Join(busy.dir, "hold")
	must(t, os.WriteFile(hold, nil, 0o600))
	busy.Start()
	idle.Start()
	t.Cleanup(func() { _ = os.Remove(hold) })
	if out, code := busy.CLI("build", "app", "main", "--repo", "demo", "--id", "first", "--owner", "e2e"); code != 0 {
		t.Fatalf("build: %d %s", code, out)
	}
	busy.WaitQueue("one build running", func(q map[string]any) bool { b, _ := q["builds"].([]any); return len(b) == 1 })

	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "nexus"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "nexus", "machines.yaml"), []byte("default: busy\nmachines:\n  - {name: busy, url: \"http://"+busy.addr+"\"}\n  - {name: idle, url: \"http://"+idle.addr+"\"}\n"), 0o600))
	env := append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir, "NEXUS_SCHEDULER__URL=")

	out, code := runClient(t, env, "build", "app", "main", "--repo", "demo", "--id", "placed", "--owner", "e2e", "--place")
	if code != 0 || !strings.Contains(out, "placed on idle: 44 GiB free in builds (claims 24), 0 of 2 build slots in use") || !strings.Contains(out, "queued build placed") {
		t.Fatalf("build --place: %d\n%s", code, out)
	}
	if job := idle.WaitJob("placed", "done", "failed"); job["state"] != "done" {
		t.Errorf("the placed build on idle: %v %v", job["state"], job["error"])
	}
	if c, _ := busy.API("GET", "/v1/jobs/placed", ""); c != 404 {
		t.Errorf("the placed build is on busy too: %d", c)
	}
	// a main job claims the baseline's 16 GiB in the models pool: busy has 36 (its build's 24
	// taken off 60), idle 60
	job := filepath.Join(dir, "job.json")
	must(t, os.WriteFile(job, []byte(jobDoc("main1", ram16, 0)), 0o600))
	if out, code := runClient(t, env, "add", job, "--place"); code != 0 || !strings.Contains(out, "placed on idle: 60 GiB free in models (claims 16)") {
		t.Errorf("add --place: %d\n%s", code, out)
	}
	if code, v := busy.API("GET", "/v1/claims", ""); code != 200 || v["builds_running"] != 1.0 || v["builds"].(map[string]any)["free_gib"] != 20.0 {
		t.Errorf("GET /v1/claims on busy: %d %v", code, v)
	}
}
