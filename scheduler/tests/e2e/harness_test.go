// End-to-end tests: build the real binary (the repository's one nexus), run "nexus daemon" as a
// subprocess with the VM service off against a fake test machine (a local directory and a mock
// model server), and drive the scheduler through the REST API, the command line and the MCP
// bridge. Nothing here touches a real machine.
package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	bin      string
	testdata string
)

func TestMain(m *testing.M) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		log.Fatal(err)
	}
	testdata = filepath.Join(root, "testdata")
	tmp, err := os.MkdirTemp("", "nexus-e2e-*")
	if err != nil {
		log.Fatal(err)
	}
	// Every daemon of the suite inherits this: the VM service stays off, so nothing touches
	// containerd or the VM service's state directory. (XDG_STATE_HOME is left alone: the
	// tools' own launchers, such as mise's shims, keep state there.)
	if err := os.Setenv("NEXUS_VM_ENABLED", "false"); err != nil {
		log.Fatal(err)
	}
	bin = filepath.Join(tmp, "nexus")
	// The repository's one binary, built as it ships: static, no cgo. (The race detector needs
	// cgo, so it is not used.)
	cmd := exec.Command("go", "build", "-p", "2", "-o", bin, ".")
	cmd.Dir = filepath.Dir(root)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmp) // log.Fatal does not return to the RemoveAll below
		log.Fatalf("build failed: %s\n%s", err, out)
	}
	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

// handedOut: the ports freeAddr gave this test process. The kernel may give a port it just
// freed again at once (about one pick in 400 repeats one of the 8 before it), and two daemons
// of a test, or a daemon and its own mock, would then share it: a worker's mock answering on
// the head's Gufo port made the head's job fail with server_not_stopped.
var (
	handedMu  sync.Mutex
	handedOut = map[int]bool{}
)

// freeAddr is a free 127.0.0.1 address whose port no earlier call in this process returned.
func freeAddr(t *testing.T) string {
	t.Helper()
	handedMu.Lock()
	defer handedMu.Unlock()
	for range 1000 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().(*net.TCPAddr)
		_ = ln.Close()
		if !handedOut[addr.Port] {
			handedOut[addr.Port] = true
			return addr.String()
		}
	}
	t.Fatal("no port that was not handed out already")
	return ""
}

func mockServer() string {
	if p := os.Getenv("NEXUS_MOCK_SERVER"); p != "" {
		return p
	}
	p := filepath.Join(testdata, "..", "..", "..", "..", "..", "tmp", "research-build", "mock_server.py")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return filepath.Join(testdata, "mock_gufo.py")
}

// Daemon is one "nexus daemon" process with its own scratch directories.
type Daemon struct {
	bin    string // the program to run; a test may switch it to another build
	t      *testing.T
	cmd    *exec.Cmd
	addr   string
	dir    string // survives a restart of the daemon
	stderr *os.File
	env    []string
}

// NewDaemonDir prepares the scratch directories, the fake machine and the configuration.
func NewDaemonDir(t *testing.T) *Daemon { t.Helper(); return NewDaemonDirWith(t, "detached") }

// NewDaemonDirWith is NewDaemonDir with the way steps are started chosen: "detached" (they
// outlive the daemon), "child", or "systemd".
func NewDaemonDirWith(t *testing.T, launch string) *Daemon {
	t.Helper()
	d := &Daemon{t: t, dir: t.TempDir(), addr: freeAddr(t), bin: bin}
	fake := filepath.Join(d.dir, "machine")
	must(t, os.MkdirAll(fake, 0o700))
	base, err := os.ReadFile(filepath.Join(testdata, "gufo.container"))
	must(t, err)
	_, mockPort, _ := net.SplitHostPort(freeAddr(t))
	must(t, os.WriteFile(filepath.Join(fake, "gufo.container"), base, 0o600))
	must(t, os.WriteFile(filepath.Join(fake, "port"), []byte(mockPort), 0o600))
	mock, _ := json.Marshal([]string{"python3", "-I", mockServer(), "--port", "{port}", "--slots", "{slots}", "--n-ctx", "{n_ctx}", "--gufo"})
	must(t, os.WriteFile(filepath.Join(fake, "mock_cmd.json"), mock, 0o600))
	sha := sha256Hex(base)
	tool := filepath.Join(testdata, "fake_tool.py")
	config := fmt.Sprintf(`listen: %s
server:
  base_url: http://localhost:%s
  health_timeout: 8s
  health_poll: 50ms
baseline:
  unit_sha256: %s
machine:
  kind: fake
  fake_root: %s
results_root: %s
ntfy:
  sink_file: %s
  topic: e2e-topic
runner:
  guard_poll: 100ms
  unit_check: 200ms
  step_launch: %s
  idle_poll: 100ms
  shutdown_timeout: 30s
tools:
  fake:
    argv: [python3, -I, %s]
    subcommands: [exp1, exp3]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    forbid: ["--models"]
    restrict: {"--model-label": [qwen, deepseek]}
    restrict_optional: true
    flags: ["--model", "--models", "--model-label", "--spans", "--sleep", "--exit", "--marker", "--progress", "--out", "--config-tag", "--server-flags", "--base-url"]
    resumable: true
  yielder:
    argv: [python3, -I, %s]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    yield_exits: [75]
  multi:
    argv: [python3, -I, %s]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    pause: file
    pause_wait: 3s
  build:
    argv: [python3, -I, %s]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    needs_server: false
    builds_images: true
    resumable: true
  model_fetch:
    argv: [python3, -I, %s]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
limits:
  companions: ["side-lock.service"]
  local_image_name: localhost/gufo-runtime
  local_image_tags: ["^(main|pr)-[0-9a-f]{12}$"]
engines:
  llama_server:
    unit: nexus-llama-server
    image_name: localhost/llamacpp-image
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    devices: [/dev/kfd, /dev/dri/renderD128]
    extra_run_args: ["--init"]
    health_timeout_min: 1
    allowed_flags: ["--model", "-m", "-md", "--ctx-size", "--parallel", "--flash-attn", "--alias", "--jinja"]
    model_flags: ["--model", "-m", "-md"]
  env_engine:
    name: env-engine
    params: env
    unit: nexus-env-engine
    image_name: localhost/example-engine
    models_root_host: /path/to/models
    models_mount: job_dir
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 1
    allowed_env:
      EXAMPLE_CTX: {range: [1024, 1048576]}
      EXAMPLE_MODE: {pattern: "^(fast|slow)$"}
    forbidden_env: [EXAMPLE_FETCH_URL]
    env_path_vars: [EXAMPLE_MODEL_FILE]
    extra_mounts:
      - {from: tokenizer, to: /tokenizer}
  config_engine:
    name: config-engine
    params: config_file
    unit: nexus-config-engine
    image_name: localhost/example-config-engine
    models_root_host: /path/to/models
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 1
    command: [cat, "{config}"]
    config_file: {container_path: /etc/engine/config.yaml, format: yaml}
    config_base:
      server: {log-level: info}
      models:
        main: {path: base/w.bin}
    allowed_config:
      models.*.max-num-seqs: {range: [1, 16]}
      server.log-level: {pattern: "^(info|debug)$"}
    config_path_keys: [models.*.path]
`, d.addr, mockPort, sha, fake, filepath.Join(d.dir, "results"), filepath.Join(d.dir, "ntfy.jsonl"), launch, tool, tool, tool, tool, tool)
	must(t, os.MkdirAll(filepath.Join(d.dir, "config", "nexus"), 0o700))
	d.WriteConfig(config)
	d.env = append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Join(d.dir, "config"), "XDG_DATA_HOME="+filepath.Join(d.dir, "data"),
		"NEXUS_EXIT_WITH_PARENT="+strconv.Itoa(os.Getpid())) // the daemon stops when this test run is gone, even if killed
	t.Cleanup(d.killMock) // always stop the mock model server
	// steps outlive the daemon now: end whatever a test left running
	t.Cleanup(func() { _ = exec.Command("pkill", "-KILL", "-f", filepath.Join(d.dir, "results")).Run() })
	return d
}

// ConfigPath is the daemon's configuration file.
func (d *Daemon) ConfigPath() string { return filepath.Join(d.dir, "config", "nexus", "config.yaml") }

// WriteConfig replaces the daemon's configuration file: doc is the scheduler's keys, written
// under the scheduler: section with the scheduler on and the VM service off.
func (d *Daemon) WriteConfig(doc string) {
	d.t.Helper()
	must(d.t, os.WriteFile(d.ConfigPath(), []byte("vm-enabled: false\nscheduler:\n  enabled: true\n"+indent(doc)), 0o600))
}

// AppendConfig adds scheduler keys to the daemon's configuration file (for a block the file
// does not have yet), at the end of its scheduler: section; SetEnv sets an environment
// variable for the daemon and the client verbs run with d.env. Both are for before Start.
func (d *Daemon) AppendConfig(text string) {
	d.t.Helper()
	f, err := os.OpenFile(d.ConfigPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	must(d.t, err)
	_, err = f.WriteString("\n" + indent(text))
	must(d.t, err)
	must(d.t, f.Close())
}

// indent moves YAML text two spaces in, into the scheduler: section.
func indent(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = "  " + l
		}
	}
	return strings.Join(lines, "\n")
}

func (d *Daemon) SetEnv(kv string) { d.env = append(d.env, kv) }

// Start runs the daemon and waits until it accepts connections. The four parts of the
// orphan-process hardening are all here: its own process group, a file (not a pipe) for
// its output, a group kill in Stop, and WaitDelay.
func (d *Daemon) Start() {
	d.t.Helper()
	var err error
	d.stderr, err = os.CreateTemp(d.dir, "daemon-stderr-*")
	must(d.t, err)
	d.cmd = exec.Command(d.bin, "daemon")
	d.cmd.Env = d.env
	d.cmd.Stdout, d.cmd.Stderr = d.stderr, d.stderr
	d.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	d.cmd.WaitDelay = 10 * time.Second
	if err := d.cmd.Start(); err != nil {
		_ = d.stderr.Close()
		d.t.Fatalf("start daemon: %v", err)
	}
	d.t.Cleanup(func() { d.Stop() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", d.addr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	d.Stop()
	d.t.Fatalf("daemon did not become ready:\n%s", d.Log())
}

func (d *Daemon) wait(sig syscall.Signal, grace time.Duration) {
	if d.cmd == nil || d.cmd.Process == nil {
		return
	}
	pgid := d.cmd.Process.Pid // pgid == pid because of Setpgid
	_ = syscall.Kill(-pgid, sig)
	done := make(chan struct{})
	go func() { _ = d.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
	}
	_ = d.stderr.Close()
	d.cmd = nil
}

// Stop ends the daemon cleanly (it restores the baseline first) and waits for it.
func (d *Daemon) Stop() { d.wait(syscall.SIGTERM, 40*time.Second) }

// Kill ends the daemon the hard way, as a crash would.
func (d *Daemon) Kill() { d.wait(syscall.SIGKILL, 5*time.Second) }

// PID is the daemon's process id (and its process group id).
func (d *Daemon) PID() int { return d.cmd.Process.Pid }

func (d *Daemon) killMock() {
	b, err := os.ReadFile(filepath.Join(d.dir, "machine", "mock.pid"))
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// Log returns what the daemon wrote.
func (d *Daemon) Log() string {
	if d.stderr == nil {
		return ""
	}
	b, _ := os.ReadFile(d.stderr.Name())
	return string(b)
}

// Machine reads a file of the fake machine.
func (d *Daemon) Machine(name string) string {
	b, _ := os.ReadFile(filepath.Join(d.dir, "machine", name))
	return string(b)
}

// API sends one REST request and returns the status and the decoded body.
func (d *Daemon) API(method, path, body string) (int, map[string]any) {
	d.t.Helper()
	req, err := http.NewRequest(method, "http://"+d.addr+path, strings.NewReader(body))
	must(d.t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatalf("%s %s: %v\n%s", method, path, err, d.Log())
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

// CLI runs a client verb against this daemon and returns its output and exit status.
func (d *Daemon) CLI(args ...string) (string, int) {
	d.t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = d.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return string(out), exit.ExitCode()
	}
	must(d.t, err)
	return string(out), 0
}

// WaitJob polls until the job's state is one of the given ones.
func (d *Daemon) WaitJob(id string, states ...string) map[string]any {
	d.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		_, job := d.API("GET", "/v1/jobs/"+id, "")
		for _, s := range states {
			if job["state"] == s {
				return job
			}
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("job %s is %v, wanted %v\n%s", id, job["state"], states, d.Log())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// WaitQueue polls until the queue state satisfies ok.
func (d *Daemon) WaitQueue(what string, ok func(q map[string]any) bool) map[string]any {
	d.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		_, q := d.API("GET", "/v1/queue", "")
		if ok(q) {
			return q
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("queue never reached: %s (last %v)\n%s", what, q, d.Log())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func baselineIdle(q map[string]any) bool {
	return q["installed"] == "baseline" && q["current_job"] == nil
}

func jobDoc(id, server string, prio int, extra ...string) string {
	args, _ := json.Marshal(append([]string{"exp1"}, extra...))
	return fmt.Sprintf(`{"id":%q,"owner":"e2e","priority":%d,"server":%s,"steps":[{"tool":"fake","args":%s}]}`, id, prio, server, args)
}

const ram16 = `{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}}`

// MCP is a "nexus mcp" bridge process spoken to over stdio, as an agent would.
type MCP struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	next int
}

// StartMCP starts the bridge and performs the MCP handshake.
func (d *Daemon) StartMCP() *MCP { return d.StartMCPEnv(d.env) }

// StartMCPEnv is StartMCP with the bridge's environment chosen: a client of several machines.
func (d *Daemon) StartMCPEnv(env []string) *MCP {
	d.t.Helper()
	m := &MCP{t: d.t, cmd: exec.Command(bin, "mcp")}
	m.cmd.Env = env
	m.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	m.cmd.WaitDelay = 5 * time.Second
	var err error
	m.in, err = m.cmd.StdinPipe()
	must(d.t, err)
	stdout, err := m.cmd.StdoutPipe()
	must(d.t, err)
	m.out = bufio.NewReaderSize(stdout, 1<<20)
	must(d.t, m.cmd.Start())
	d.t.Cleanup(func() {
		_ = m.in.Close()
		_ = syscall.Kill(-m.cmd.Process.Pid, syscall.SIGKILL)
		_ = m.cmd.Wait()
	})
	init := m.Request("initialize", map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e", "version": "0"}})
	if info, _ := init["result"].(map[string]any)["serverInfo"].(map[string]any); info["name"] != "nexus" {
		d.t.Fatalf("initialize: %v", init)
	}
	m.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	return m
}

func (m *MCP) send(msg map[string]any) {
	m.t.Helper()
	b, _ := json.Marshal(msg)
	if _, err := m.in.Write(append(b, '\n')); err != nil {
		m.t.Fatalf("write to the bridge: %v", err)
	}
}

// Request sends one JSON-RPC request and returns the answer with the same id.
func (m *MCP) Request(method string, params any) map[string]any {
	m.t.Helper()
	m.next++
	m.send(map[string]any{"jsonrpc": "2.0", "id": m.next, "method": method, "params": params})
	type answer struct {
		msg map[string]any
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		for {
			line, err := m.out.ReadBytes('\n')
			if err != nil {
				ch <- answer{err: err}
				return
			}
			var msg map[string]any
			if json.Unmarshal(bytes.TrimSpace(line), &msg) == nil && msg["id"] == float64(m.next) {
				ch <- answer{msg: msg}
				return
			}
		}
	}()
	select {
	case a := <-ch:
		if a.err != nil {
			m.t.Fatalf("read from the bridge: %v", a.err)
		}
		return a.msg
	case <-time.After(20 * time.Second):
		m.t.Fatalf("no answer to %s", method)
		return nil
	}
}

// Tool calls a tool. It returns the decoded JSON result, or the error text and true.
func (m *MCP) Tool(name string, args map[string]any) (map[string]any, string, bool) {
	m.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	resp := m.Request("tools/call", map[string]any{"name": name, "arguments": args})
	res, ok := resp["result"].(map[string]any)
	if !ok {
		m.t.Fatalf("%s: no result: %v", name, resp)
	}
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		m.t.Fatalf("%s: empty content: %v", name, resp)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	if isErr, _ := res["isError"].(bool); isErr {
		return nil, text, true
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		m.t.Fatalf("%s: the result is not JSON: %s", name, text)
	}
	return out, text, false
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
