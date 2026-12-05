package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"nexus/internal/domain"
	"nexus/internal/infra/gitfetch"
	"nexus/internal/infra/steprun"
	"nexus/internal/infra/workspace"
	"nexus/internal/testkit"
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
