package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gitfetch"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// buildEnv is a scratch queue with builds on: a tiny bare repository, the test profile "app"
// (claiming claim GiB) and a workspace root in the test's directory that counts as a RAM disk
// while the file not_ram is absent.
type buildEnv struct {
	*env
	repo    string
	commits []string
	wsRoot  string
	prof    *domain.BuildProfile
	cmds    *cmdLog
}

func newBuildEnv(t *testing.T, claim int) *buildEnv {
	return newBuildEnvSteps(t, claim, nil)
}

// newBuildEnvSteps is newBuildEnv whose runner starts steps through wrap(cmdLog) when wrap is
// given (a runner that says it starts steps in containers, say).
func newBuildEnvSteps(t *testing.T, claim int, wrap func(*cmdLog) domain.StepRunner) *buildEnv {
	e := newEnv(t)
	be := &buildEnv{env: e}
	be.repo, be.commits = testkit.GitRepo(t)
	be.wsRoot = filepath.Join(e.dir, "ws")
	be.prof = testkit.BuildProfile(be.repo, claim)
	e.cfg.Policy.Builds = &domain.BuildSettings{WorkspaceRoot: be.wsRoot, Slots: 2, KeepWorkspaces: true, RetentionDays: 7, MaxArtifactsGiB: 1,
		Profiles: map[string]*domain.BuildProfile{"app": be.prof}}
	e.cfg.Policy.Memory = &domain.MemorySettings{CapacityGiB: 64, BaselineGiB: 16}
	notRAM := filepath.Join(e.dir, "not_ram")
	e.ws = &workspace.Root{Dir: be.wsRoot, IsRAMFunc: func(string) (bool, error) {
		_, err := os.Stat(notRAM)
		return err != nil, nil
	}}
	e.fetcher = gitfetch.Git{}
	be.cmds = &cmdLog{StepRunner: steprun.Runner{}, oom: filepath.Join(e.dir, "oom")}
	e.steps = be.cmds
	if wrap != nil {
		e.steps = wrap(be.cmds)
	}
	e.build()
	return be
}

// buildDoc is a build job of the repository "demo".
func (be *buildEnv) buildDoc(id, ref string, extra ...string) string {
	params := ""
	if len(extra) > 0 {
		params = `,"params":{` + strings.Join(extra, ",") + `}`
	}
	return fmt.Sprintf(`{"id":%q,"owner":"agent","build":{"profile":"app","repo":"demo","ref":%q%s}}`, id, ref, params)
}

// cmdLog is the real step runner that keeps the commands it was given, and whose steps say
// they were killed for memory while the file oom exists (the claim is never proven with real
// memory).
type cmdLog struct {
	domain.StepRunner
	oom  string
	mu   sync.Mutex
	cmds []domain.StepCommand
}

func (c *cmdLog) Start(ctx context.Context, cmd domain.StepCommand) (domain.StepProcess, error) {
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd)
	c.mu.Unlock()
	p, err := c.StepRunner.Start(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return oomProc{StepProcess: p, oom: c.oom}, nil
}

func (c *cmdLog) all() []domain.StepCommand {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]domain.StepCommand{}, c.cmds...)
}

type oomProc struct {
	domain.StepProcess
	oom string
}

// ExitCode is that of a process the kernel killed (SIGKILL) while the file oom exists.
func (p oomProc) ExitCode() int {
	if p.OOMKilled() {
		return -1
	}
	return p.StepProcess.ExitCode()
}

func (p oomProc) OOMKilled() bool {
	_, err := os.Stat(p.oom)
	return err == nil
}

// A build fetches the commit into a workspace, runs the profile's steps there with its
// environment, the claim and the weights, keeps the artifacts with their digests, posts
// numbers only, and keeps the workspace for the next build of the repository, which reuses it.
func TestBuildRunsAndKeepsArtifacts(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.prof.Wrapper = []string{"/usr/bin/env"}
	be.submit(be.buildDoc("b1", be.commits[1], `"package":"server"`))
	be.run(be.is("b1", domain.JobDone), nil)
	j := be.job("b1")
	eq(t, "steps", outcomes(j), "ok ok ok")
	eq(t, "lane", j.Spec.LaneName(), domain.LaneBuild)
	b := j.Run.Build
	eq(t, "commit", b.Commit, be.commits[1])
	if len(b.Artifacts) != 1 || b.Artifacts[0].Name != "target/release/server" || b.Artifacts[0].Bytes != 16 || len(b.Artifacts[0].SHA256) != 64 {
		t.Fatalf("artifacts: %+v", b.Artifacts)
	}
	if st, err := os.Stat(filepath.Join(j.Run.Results, "artifacts", "target", "release", "server")); err != nil || st.Size() != 16 {
		t.Errorf("the artifact is not in the results: %v", err)
	}
	ws := filepath.Join(be.wsRoot, "app--demo")
	eq(t, "workspace", b.Workspace, "app--demo")
	eq(t, "reused", b.Reused, false)
	if env, _ := os.ReadFile(filepath.Join(ws, "env-compile.txt")); string(env) != "CARGO_TARGET_DIR="+ws+"/target\n" {
		t.Errorf("the profile's environment: %q", env)
	}
	cmds := be.cmds.all()
	if len(cmds) != 2 {
		t.Fatalf("commands: %d", len(cmds))
	}
	c := cmds[0]
	eq(t, "dir", c.Dir, ws)
	eq(t, "wrapper", c.Argv[0], "/usr/bin/env")
	eq(t, "placeholder", c.Argv[len(c.Argv)-3], "target/release/server")
	eq(t, "properties", strings.Join(c.Properties, " "), "MemoryMax=8G MemorySwapMax=0 CPUWeight=idle IOWeight=10")
	if _, err := os.Stat(filepath.Join(ws, "README")); err != nil {
		t.Error("the workspace was not kept")
	}
	var done bool
	for _, n := range be.note.all() {
		if n.Title == "nexus job done b1" {
			done = true
			bb, _ := n.Body["build"].(map[string]any)
			eq(t, "posted artifacts", fmt.Sprint(bb["artifacts"], " ", bb["artifact_bytes"]), "1 16")
			eq(t, "lane posted", n.Body["lane"], any("build"))
		}
	}
	if !done {
		t.Errorf("no done post: %v", be.note.titles())
	}
	// the next build of the repository takes the kept workspace (an incremental build)
	be.submit(be.buildDoc("b2", "main"))
	be.run(be.is("b2", domain.JobDone), nil)
	j2 := be.job("b2")
	eq(t, "second reused", j2.Run.Build.Reused, true)
	eq(t, "second workspace", j2.Run.Build.Workspace, "app--demo")
	eq(t, "second artifact", j2.Run.Build.Artifacts[0].Name, "target/release/cli")
}

// A ref that is not in the repository fails the fetch: the job fails with fetch_failed, the
// commands do not run and the workspace is removed.
func TestBuildFetchFails(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.submit(be.buildDoc("bf", "release/9.9"))
	be.run(be.is("bf", domain.JobFailed), nil)
	j := be.job("bf")
	eq(t, "error", j.Error, domain.CodeBuildFetch)
	eq(t, "steps", outcomes(j), "failed skipped skipped")
	eq(t, "commands", len(be.cmds.all()), 0)
	if _, err := os.Stat(filepath.Join(be.wsRoot, "app--demo")); err == nil {
		t.Error("the workspace of a failed fetch stayed")
	}
	if b, _ := os.ReadFile(j.Run.Steps[0].Log); !strings.Contains(string(b), "$ git") {
		t.Errorf("the fetch log: %s", b)
	}
}

// A step that is killed for memory fails the build with claim_exceeded; a step that fails
// ends it with step_failed, the later steps skipped; a glob that matches nothing fails it with
// artifacts_failed; a workspace root that is not a RAM disk fails it before anything runs.
func TestBuildFailures(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.write("../oom", "")
	be.submit(be.buildDoc("oom", "main"))
	be.run(be.is("oom", domain.JobFailed), nil)
	j := be.job("oom")
	eq(t, "oom error", j.Error, domain.CodeClaimExceeded)
	eq(t, "oom steps", outcomes(j), "ok failed skipped")
	_ = os.Remove(filepath.Join(be.dir, "oom"))

	be.prof.Steps[0].Argv = append(be.prof.Steps[0].Argv, "--exit", "3")
	be.submit(be.buildDoc("fails", "main"))
	be.run(be.is("fails", domain.JobFailed), nil)
	j = be.job("fails")
	eq(t, "failed error", j.Error, domain.CodeStepFailed)
	eq(t, "failed steps", outcomes(j), "ok failed skipped")
	be.prof.Steps[0].Argv = be.prof.Steps[0].Argv[:len(be.prof.Steps[0].Argv)-2]

	be.prof.Artifacts = []string{"target/release/nothing-{package}"}
	be.submit(be.buildDoc("noart", "main"))
	be.run(be.is("noart", domain.JobFailed), nil)
	j = be.job("noart")
	eq(t, "artifacts error", j.Error, domain.CodeArtifactsFailed)
	if b, _ := os.ReadFile(filepath.Join(j.Run.Results, "artifacts.log")); !strings.Contains(string(b), "matched no file") {
		t.Errorf("artifacts.log: %q", b)
	}

	be.write("../not_ram", "")
	be.submit(be.buildDoc("notram", "main"))
	be.run(be.is("notram", domain.JobFailed), nil)
	j = be.job("notram")
	eq(t, "not ram error", j.Error, domain.CodeWorkspaceNotRAM)
	eq(t, "not ram steps", outcomes(j), "skipped skipped skipped")
}

// Builds run beside a main job and beside each other up to builds.slots, each in its own
// workspace, and the ledger has a build lane.
func TestBuildsRunBesideTheMainLane(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	hold := filepath.Join(be.dir, "hold")
	be.write("../hold", "")
	be.prof.Steps[1].Argv = append(be.prof.Steps[1].Argv, "--hold-file", hold, "--marker", be.marker)
	be.add("m1", ram16, 0, "--spans", "3", "--sleep", "0.3")
	be.submit(be.buildDoc("b1", "main"))
	be.submit(be.buildDoc("b2", "main"))
	be.submit(be.buildDoc("b3", "main"))
	both := func() bool {
		q, _ := be.svc.Queue(context.Background())
		return len(q.Builds) == 2
	}
	be.run(func() bool {
		if both() {
			_ = os.Remove(hold)
		}
		return be.is("b3", domain.JobDone)() && be.is("m1", domain.JobDone)()
	}, nil)
	names := map[string]bool{}
	for _, id := range []string{"b1", "b2"} {
		names[be.job(id).Run.Build.Workspace] = true
	}
	if len(names) != 2 {
		t.Errorf("two builds at once shared a workspace: %v", names)
	}
	rows, err := be.store.UsageList(context.Background(), domain.UsageFilter{Lane: domain.LaneBuild, Slot: -1})
	if err != nil {
		t.Fatal(err)
	}
	var buildRows int
	for _, iv := range rows {
		if iv.Lane == domain.LaneBuild && iv.JobID != "" {
			buildRows++
		}
	}
	if buildRows == 0 {
		t.Error("the ledger has no build lane rows")
	}
}

// The artifacts' retention: past max_artifacts_gib the oldest job's artifacts go, and those of
// jobs finished more than retention_days ago go (the record's end is moved back); the record stays,
// marked removed.
func TestArtifactRetention(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.cfg.Policy.Builds.MaxArtifactsGiB = 20.0 / (1 << 30) // 20 bytes: one job's 16
	be.build()
	for _, id := range []string{"b1", "b2"} {
		be.submit(be.buildDoc(id, "main"))
		be.run(be.is(id, domain.JobDone), nil)
	}
	b1, b2 := be.job("b1"), be.job("b2")
	eq(t, "the oldest is removed past the cap", b1.Run.Build.ArtifactsRemoved, true)
	eq(t, "the newest stays", b2.Run.Build.ArtifactsRemoved, false)
	eq(t, "the record stays", len(b1.Run.Build.Artifacts), 1)
	if _, err := os.Stat(filepath.Join(b1.Run.Results, "artifacts")); err == nil {
		t.Error("the removed artifacts are still there")
	}
	if _, err := os.Stat(filepath.Join(b2.Run.Results, "artifacts", "target", "release", "cli")); err != nil {
		t.Error("the kept artifact is gone")
	}
	old := time.Now().Add(-8 * 24 * time.Hour) // b2 finished eight days ago
	b2.FinishedAt = &old
	if err := be.store.UpdateJob(context.Background(), b2); err != nil {
		t.Fatal(err)
	}
	be.cfg.Policy.Builds.MaxArtifactsGiB = 1
	be.build()
	be.submit(be.buildDoc("b3", "main"))
	be.run(be.is("b3", domain.JobDone), nil)
	eq(t, "past retention_days", be.job("b2").Run.Build.ArtifactsRemoved, true)
	eq(t, "the new job's stay", be.job("b3").Run.Build.ArtifactsRemoved, false)
}

// A build is paused at once (a graceful pause is refused: its commands report no progress):
// its step's processes are stopped, so its slot and its claim are freed while it is paused,
// and resume-job runs that step again from its start in the same workspace.
func TestBuildPauseStopsItsStep(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	ctx := context.Background()
	hold := filepath.Join(be.dir, "hold")
	be.write("../hold", "")
	be.prof.Steps[0].Argv = append(be.prof.Steps[0].Argv, "--hold-file", hold, "--marker", be.marker)
	be.submit(be.buildDoc("b1", "main"))
	var pid int
	be.run(be.is("b1", domain.JobPaused), func() {
		pid = be.job("b1").Run.Steps[1].PID
		// the step has a process; pause it once it has begun its work (marked it), else a pause
		// that comes before the tool wrote its mark counts one run fewer
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if marks, _ := os.ReadFile(be.marker); strings.Contains(string(marks), "compile start") {
				break
			}
		}
		if _, err := be.svc.PauseJob(ctx, "b1", "", ""); err != domain.ErrPauseNotResumable {
			t.Errorf("a graceful pause of a build: %v", err)
		}
		res, err := be.svc.PauseJob(ctx, "b1", domain.PauseNow, "")
		if err != nil || !res.RestartsStep || !strings.Contains(res.Message, "slot and its claim are freed") {
			t.Errorf("pause --now: %+v %v", res, err)
		}
	})
	if pid <= 1 {
		t.Fatalf("the compile step had no process: %d", pid)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Errorf("the paused build's step (pid %d) is still alive", pid)
	}
	if q := be.queue(); len(q.Builds) != 0 || q.Memory == nil || q.Memory.BuildsGiB != 0 {
		t.Errorf("a paused build holds its slot or claim: builds %v, memory %+v", q.Builds, q.Memory)
	}
	eq(t, "steps while paused", outcomes(be.job("b1")), "ok paused ")
	_ = os.Remove(hold)
	if _, err := be.svc.ResumeJob(ctx, "b1"); err != nil {
		t.Fatal(err)
	}
	be.run(be.is("b1", domain.JobDone), nil)
	j := be.job("b1")
	eq(t, "steps", outcomes(j), "ok ok ok")
	eq(t, "commands", len(be.cmds.all()), 3) // compile twice, check once
	marks, _ := os.ReadFile(be.marker)
	eq(t, "the compile step ran again", strings.Count(string(marks), "compile start"), 2)
	eq(t, "the compile step's resumes", j.Run.Steps[1].Resumes, 1)
	eq(t, "same workspace", j.Run.Build.Workspace, "app--demo")
}

func TestBuildProfileContainerImageSynthesizesPodmanArgs(t *testing.T) {
	be := newBuildEnv(t, 4)
	script := filepath.Join(be.dir, "fake-podman")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho ran \"$@\"\ntouch out.bin\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	be.prof.Wrapper = nil
	be.prof.Image = "localhost/rust-builder:1"
	be.prof.Volumes = []string{"/srv/ram:/srv/ram"}
	be.prof.Env = map[string]string{"SCCACHE_DIR": "/srv/ram/sccache"}
	be.prof.Steps = []domain.BuildStep{{Name: "compile", Argv: []string{"cargo", "build"}}}
	be.prof.Artifacts = []string{"out.bin"}

	// Intercept cmdLog.Start before Podman runs if podman isn't invoked, or inspect captured command via wrapper-like check:
	// Since podman binary on host may not be our fake script, just inspect buildCommand directly using a failing start or PATH.
	t.Setenv("PATH", be.dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Rename fake-podman to podman so Runner's real StepRunner invokes our fake podman script cleanly.
	if err := os.Rename(script, filepath.Join(be.dir, "podman")); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if _, err := be.svc.Submit(ctx, []byte(be.buildDoc("b-img", "main"))); err != nil {
		t.Fatal(err)
	}
	be.run(be.is("b-img", domain.JobDone), nil)
	cmds := be.cmds.all()
	if len(cmds) != 1 {
		t.Fatalf("commands = %d, want 1", len(cmds))
	}
	joined := strings.Join(cmds[0].Argv, " ")
	for _, want := range []string{"podman run --rm -i", "-v /srv/ram:/srv/ram", "-e SCCACHE_DIR=/srv/ram/sccache", "localhost/rust-builder:1", "cargo build"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv %q missing %q", joined, want)
		}
	}
}

type noopStepProc struct{ ch chan struct{} }

func (p noopStepProc) PID() int                  { return 42 }
func (p noopStepProc) Handle() domain.StepHandle { return domain.StepHandle{} }
func (p noopStepProc) Done() <-chan struct{}     { return p.ch }
func (p noopStepProc) ExitCode() int             { return 0 }
func (p noopStepProc) Stop(context.Context)      {}
func (p noopStepProc) OOMKilled() bool           { return false }

type captureStepRunner struct {
	domain.StepRunner
}

func (captureStepRunner) Start(_ context.Context, cmd domain.StepCommand) (domain.StepProcess, error) {
	_ = os.WriteFile(filepath.Join(cmd.Dir, "out.bin"), []byte("1234567890123456"), 0o644)
	ch := make(chan struct{})
	close(ch)
	return noopStepProc{ch: ch}, nil
}

func TestBuildProfileSandboxWrapsPodmanArgs(t *testing.T) {
	be := newBuildEnv(t, 4)
	be.cmds.StepRunner = captureStepRunner{StepRunner: be.cmds.StepRunner}
	be.prof.Wrapper = nil
	be.prof.Image = "localhost/android-builder:1"
	be.prof.Runtime = "podman"
	be.prof.Isolation = "sandbox"
	be.prof.Allow = []string{"192.168.241.2:8781"}
	be.prof.Steps = []domain.BuildStep{{Name: "compile", Argv: []string{"gradle", "assemble"}}}
	be.prof.Artifacts = []string{"out.bin"}

	ctx := context.Background()
	if _, err := be.svc.Submit(ctx, []byte(be.buildDoc("b-sbx", "main"))); err != nil {
		t.Fatal(err)
	}
	be.run(be.is("b-sbx", domain.JobDone), nil)
	cmds := be.cmds.all()
	if len(cmds) != 1 {
		t.Fatalf("commands = %d, want 1", len(cmds))
	}
	joined := strings.Join(cmds[0].Argv, " ")
	for _, want := range []string{
		"_podman-sandbox --allow 192.168.241.2:8781 -- podman run --rm -i",
		"localhost/android-builder:1 gradle assemble",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("sandboxed argv %q missing %q", joined, want)
		}
	}
}

// containerCmdLog is a cmdLog that says it starts steps in containers, as
// runner.step_launch: container does.
type containerCmdLog struct{ *cmdLog }

func (containerCmdLog) RunsStepInContainer() bool { return true }

// An image profile under containerd or kata never runs its step on the host when steps are
// not launched in containers, and a runtime the runner does not know fails closed: the step
// is not started, the job fails with spawn_failed and says why.
func TestBuildImageProfileRefusesHostFallthrough(t *testing.T) {
	t.Parallel()
	cases := map[string]struct{ runtime, want string }{
		"containerd": {"containerd", "runner.step_launch: container"},
		"kata":       {"kata", "runner.step_launch: container"},
		"unknown":    {"firecracker", `unknown runtime "firecracker"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			be := newBuildEnv(t, 4)
			be.prof.Wrapper = nil
			be.prof.Image = "localhost/builder:1"
			be.prof.Runtime = c.runtime
			be.prof.Steps = []domain.BuildStep{{Name: "compile", Argv: []string{"/bin/sh", "-c", "touch ran-on-host"}}}
			be.prof.Artifacts = nil // no artifacts step to overwrite the error detail
			be.submit(be.buildDoc("b-"+name, "main"))
			be.run(be.is("b-"+name, domain.JobFailed), nil)
			j := be.job("b-" + name)
			if n := len(be.cmds.all()); n != 0 {
				t.Fatalf("%d commands started, want none", n)
			}
			last := j.Run.Steps[len(j.Run.Steps)-1]
			eq(t, "outcome", last.Outcome, domain.OutcomeSpawnFailed)
			eq(t, "error", j.Error, domain.CodeStepFailed)
			if !strings.Contains(j.Run.ErrorDetail, c.want) || !strings.Contains(j.Run.ErrorDetail, `"app"`) {
				t.Errorf("error detail %q does not name the profile and %q", j.Run.ErrorDetail, c.want)
			}
			if _, err := os.Stat(filepath.Join(be.wsRoot, "app--demo", "ran-on-host")); err == nil {
				t.Error("the step ran on the host")
			}
		})
	}
}

// With container step launch, a containerd profile hands the runner its image and runtime
// and the raw step argv, which the container runner starts in the image.
func TestBuildContainerdProfileWithContainerSteps(t *testing.T) {
	t.Parallel()
	be := newBuildEnvSteps(t, 4, func(c *cmdLog) domain.StepRunner {
		c.StepRunner = captureStepRunner{StepRunner: c.StepRunner}
		return containerCmdLog{c}
	})
	be.prof.Wrapper = nil
	be.prof.Image = "localhost/builder:1"
	be.prof.Runtime = "containerd"
	be.prof.Steps = []domain.BuildStep{{Name: "compile", Argv: []string{"cargo", "build"}}}
	be.prof.Artifacts = []string{"out.bin"}
	be.submit(be.buildDoc("b-ctrd", "main"))
	be.run(be.is("b-ctrd", domain.JobDone), nil)
	cmds := be.cmds.all()
	if len(cmds) != 1 {
		t.Fatalf("commands = %d, want 1", len(cmds))
	}
	eq(t, "argv", strings.Join(cmds[0].Argv, " "), "cargo build")
	eq(t, "image", cmds[0].Image, "localhost/builder:1")
	eq(t, "runtime", cmds[0].Runtime, "containerd")
}
