// Package testkit holds helpers shared by nexus's tests: the test policy, the baseline
// unit, and the paths of the stand-in tools under testdata/.
package testkit

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Root is the scheduler's root directory (scheduler/ in the repository).
func Root() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// Testdata returns a path under testdata/.
func Testdata(name string) string { return filepath.Join(Root(), "testdata", name) }

// Baseline returns the baseline unit text used by the tests and its sha256.
func Baseline(t testing.TB) (string, string) {
	t.Helper()
	b, err := os.ReadFile(Testdata("gufo.container"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b), domain.SHA256Text(string(b))
}

// MockServer returns the mock model server script: $NEXUS_MOCK_SERVER when set, else the
// fuller mock in the owner's scratch area when the tests run there, else the minimal one.
func MockServer() string {
	if p := os.Getenv("NEXUS_MOCK_SERVER"); p != "" {
		return p
	}
	p := filepath.Join(Root(), "..", "..", "..", "..", "..", "tmp", "research-build", "mock_server.py")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return Testdata("mock_gufo.py")
}

var (
	portMu   sync.Mutex
	usedPort = map[int]bool{}
)

// FreePort returns a free loopback port, avoiding reusing a port already handed out in this process.
func FreePort(t testing.TB) int {
	t.Helper()
	for range 32 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		portMu.Lock()
		taken := usedPort[port]
		if !taken {
			usedPort[port] = true
		}
		portMu.Unlock()
		if !taken {
			return port
		}
	}
	t.Fatal("could not allocate a distinct free port")
	return 0
}

// FakeTool is the allowlist entry for the stand-in experiment tool.
func FakeTool(resumable bool) domain.Tool {
	return domain.Tool{
		Argv:        []string{"python3", "-I", Testdata("fake_tool.py")},
		Subcommands: []string{"exp1", "exp3"},
		Inject:      map[string]string{"--out": domain.InjectOut, "--config-tag": domain.InjectJobID, "--server-flags": domain.InjectServerFlags, "--base-url": domain.InjectBaseURL},
		Forbid:      []string{"--models"},
		Resumable:   resumable,
	}
}

// LocalImageName is the repository of locally built images in the tests' policy.
const LocalImageName = "localhost/gufo-runtime"

// multiTool stands for a tool that runs several things at once and is paused by a request
// file. Its pause_wait is short, so that the forced path can be tested.
func multiTool() domain.Tool {
	t := FakeTool(true)
	t.Pause, t.PauseWaitSeconds = domain.PauseByFile, 2
	return t
}

// yieldTool stands for a tool whose exit status 75 means "the host is gone, run me again"
// (yield_exits: [75]); byFile also makes it a tool that is paused by request file, where
// the same status 75 is the answer to a pause request.
func yieldTool(byFile bool) domain.Tool {
	t := FakeTool(true)
	if byFile {
		t = multiTool()
	}
	t.YieldExits = []int{domain.PausedExit}
	return t
}

// buildTool stands for a tool that builds images and does not use the model server.
func buildTool() domain.Tool {
	t := FakeTool(true)
	t.NoServer, t.BuildsImages = true, true
	return t
}

// EngineUnit is the unit name of the engine in the tests' policy.
const EngineUnit = "nexus-llama-server"

// Engine returns the settings of the engine the tests' policy configures.
func Engine() *domain.EngineSettings {
	return &domain.EngineSettings{
		Name: "llama-server", Unit: "nexus-llama-server", ImageName: "localhost/llamacpp-test", ModelsRootHost: "/path/to/models", ContainerModels: "/models",
		ContainerPort: 8080, Publish: []string{"127.0.0.1:8080:8080"}, Devices: []string{"/dev/kfd", "/dev/dri/renderD128"},
		ExtraRunArgs: []string{"--group-add", "keep-groups", "--ulimit", "memlock=-1:-1", "--tmpfs", "/root/.cache", "--tmpfs", "/tmp", "--init"},
		HealthPath:   "/health", HealthTimeout: 6 * time.Second,
		AllowedFlags: []string{"--model", "-m", "-md", "--model-draft", "--mtp-model", "--ctx-size", "-c", "--parallel", "-np", "--flash-attn", "-fa",
			"--n-gpu-layers", "-ngl", "--alias", "--temp", "--jinja", "--metrics", "--slots", "--draft-model", "--spec-draft-n-max", "--cache-ram", "--load-mode"},
		ModelFlags: []string{"--model", "-m", "-md", "--model-draft", "--draft-model", "--mtp-model"},
		FlagRanges: map[string][2]int{"--parallel": {1, 8}, "-np": {1, 8}},
	}
}

// EnvEngineUnit is the unit name of the env engine in the tests' policy.
const EnvEngineUnit = "nexus-env-engine"

// EnvEngine returns the settings of an engine configured by environment variables that
// mounts one directory of the models root and listens on a port other than the one it is
// published on (container 8731, host 8080).
func EnvEngine() *domain.EngineSettings {
	return &domain.EngineSettings{
		Name: "env-engine", Params: domain.ParamsEnv, Unit: EnvEngineUnit, ImageName: "localhost/example-engine",
		ModelsRootHost: "/path/to/models", ContainerModels: "/models", ContainerPort: 8731,
		Publish: []string{"127.0.0.1:8080:8731"}, Devices: []string{"/dev/example"}, ExtraRunArgs: []string{"--init"},
		HealthPath: "/health", HealthTimeout: 6 * time.Second,
		AllowedEnv: map[string]domain.EnvRule{
			"EXAMPLE_CTX":  {Kind: domain.RuleRange, Min: 1024, Max: 1048576},
			"EXAMPLE_MODE": {Kind: domain.RulePattern, Pattern: "^(fast|slow)$"},
			"EXAMPLE_TEMP": {Kind: domain.RulePositive},
		},
		ForbiddenEnvNames: []string{"EXAMPLE_FETCH_URL", "EXAMPLE_DOWNLOAD*"},
		EnvPathVars:       []string{"EXAMPLE_MODEL_FILE"},
		ModelsMount:       domain.MountJobDir,
		ExtraMounts:       []domain.ExtraMount{{From: "tokenizer", To: "/tokenizer"}},
	}
}

// ConfigEngineUnit is the unit name of the config-file engine in the tests' policy.
const ConfigEngineUnit = "nexus-config-engine"

// ConfigEngine returns the settings of an engine that reads every serving setting from one
// YAML file: "server --config /etc/engine/config.yaml", nothing else.
func ConfigEngine() *domain.EngineSettings {
	return &domain.EngineSettings{
		Name: "config-engine", Params: domain.ParamsConfigFile, Unit: ConfigEngineUnit, ImageName: "localhost/example-config-engine",
		ModelsRootHost: "/path/to/models", ContainerModels: "/models", ContainerPort: 8731,
		Publish: []string{"127.0.0.1:8080:8731"}, HealthPath: "/health", HealthTimeout: 6 * time.Second,
		Command:    []string{"server", "--config", "{config}"},
		ConfigFile: &domain.ConfigFile{ContainerPath: "/etc/engine/config.yaml", Format: domain.ConfigFormatYAML},
		ConfigBase: map[string]any{
			"server": map[string]any{"log-level": "info", "port": int64(8731)},
			"models": map[string]any{"main": map[string]any{"max-num-seqs": int64(4), "path": "base.bin"}},
		},
		AllowedConfig: map[string]domain.EnvRule{
			"models.*.max-num-seqs": {Kind: domain.RuleRange, Min: 1, Max: 16},
			"models.*.dtype":        {Kind: domain.RulePattern, Pattern: "^(auto|fp8)$"},
			"models.*.temperature":  {Kind: domain.RulePositive},
			"server.log-level":      {Kind: domain.RulePattern, Pattern: "^(info|debug)$"},
		},
		ConfigPathKeys: []string{"models.*.path"},
	}
}

// PolicyWithConfigEngine is Policy with the config-file engine added.
func PolicyWithConfigEngine(port int) *domain.Policy {
	p := Policy(port)
	p.Engines["config-engine"] = ConfigEngine()
	return p
}

// Policy is the policy the tests check jobs against. port is the mock server's port.
func Policy(port int) *domain.Policy {
	return &domain.Policy{
		Tools: map[string]domain.Tool{
			"fake":  FakeTool(true),
			"fetch": FakeTool(true), // a background-lane tool (see BackgroundTools)
			"plain": FakeTool(false),
			"build": buildTool(),
			"multi": multiTool(),
			// a tool that yields on exit 75, in the main lane and in the background lane,
			// and one that does so and is paused by file as well
			"yielder": yieldTool(false), "yielder_file": yieldTool(true), "fetchy": yieldTool(false),
			"bench": {Argv: []string{"python3", "-I", Testdata("fake_tool.py")}, Subcommands: []string{"run"},
				Forbid: []string{"--models"}, Restrict: map[string][]string{"--model-label": {"qwen", "qwen-fast"}}},
		},
		ProtectedFlags:     []string{"--host", "--port"},
		VolumeHostPrefixes: []string{".local/share/gufo/"},
		ServiceSettings:    []string{"MemorySwapMax", "MemoryHigh", "MemoryMax", "TimeoutStartSec"},
		Companions:         []string{"side-lock.service", "side-other.service"},
		EnvironmentNames:   []string{`GUFO_[A-Z_]+`, `OMP_NUM_THREADS`},
		LocalImageName:     LocalImageName,
		LocalImageTags:     []string{`^(main|pr)-[0-9a-f]{12}$`},
		ServerBaseURL:      "http://localhost:" + strconv.Itoa(port),
		DefaultTopic:       "test-topic",
		DefaultGuards:      domain.Guards{MinMemAvailableGiB: 6, StepTimeoutMin: 180, JobTimeoutMin: 720},
		BackgroundTools:    []string{"fetch"},
		BackgroundSlots:    1,
		Engines:            map[string]*domain.EngineSettings{domain.EngineLlamaServer: Engine(), "env-engine": EnvEngine()},
	}
}

// GitRepo makes a bare git repository with two commits in a new directory under t's
// temporary directory and returns its path and the two commit ids (oldest first). Each
// commit holds README and src/main.txt. It needs git on PATH.
func GitRepo(t testing.TB) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	bare := filepath.Join(dir, "repo.git")
	run := func(cwd string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t",
			"GIT_COMMITTER_EMAIL=t@example.org", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	run(dir, "init", "-q", "-b", "main", work)
	var commits []string
	for i, text := range []string{"one", "two"} {
		_ = os.WriteFile(filepath.Join(work, "README"), []byte("demo "+text+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(work, "src", "main.txt"), []byte(text+"\n"), 0o600)
		run(work, "add", "-A")
		run(work, "commit", "-q", "-m", fmt.Sprintf("commit %d", i+1))
		commits = append(commits, run(work, "rev-parse", "HEAD"))
	}
	run(dir, "clone", "-q", "--bare", work, bare)
	return bare, commits
}

// BuildProfile is a build profile for the tests: the repository "demo" at repo, URLs of
// git.example.org/team, the refs main and release/N, the parameters package (cli or server,
// default cli) and features, two steps of the stand-in build script (compile writes
// target/release/PACKAGE, check does nothing) and the artifact glob target/release/{package}.
func BuildProfile(repo string, memGiB int) *domain.BuildProfile {
	def := "cli"
	empty := ""
	script := Testdata("fake_build.py")
	return &domain.BuildProfile{Name: "app",
		Repos:        map[string]string{"demo": repo},
		RepoPatterns: []string{`^https://git\.example\.org/team/[a-z0-9-]+\.git$`},
		Refs:         []string{`^main$`, `^release/[0-9.]+$`},
		Params: map[string]domain.BuildParam{"package": {Values: []string{"cli", "server"}, Default: &def},
			"features": {Pattern: `^[a-z0-9_,-]{0,100}$`, Default: &empty}},
		Steps: []domain.BuildStep{
			{Name: "compile", Argv: []string{"python3", "-I", script, "compile", "--write", "target/release/{package}", "--env", "CARGO_TARGET_DIR"}},
			{Name: "check", Argv: []string{"python3", "-I", script, "check"}},
		},
		Env:       map[string]string{"CARGO_TARGET_DIR": "{workspace}/target"},
		Artifacts: []string{"target/release/{package}"}, MaxArtifactMiB: 1, MaxJobArtifactsMiB: 2,
		MemoryGiB: memGiB, TimeoutMin: 10, CPUWeight: "idle", IOWeight: 10}
}
