package e2e

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// twoMachines starts two daemons that call themselves head and periph, and returns them with
// the environment of a client that lists both (head is its default).
func twoMachines(t *testing.T) (head, periph *Daemon, client []string) {
	t.Helper()
	head, periph = NewDaemonDir(t), NewDaemonDir(t)
	head.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=head-box")
	periph.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=periph-box")
	head.AppendConfig("peers:\n  list:\n    - {name: periph, url: \"http://" + periph.addr + "\"}\n    - {name: spare, url: \"http://127.0.0.1:9\"}\n")
	periph.Start()
	head.Start()
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "nexus"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "nexus", "machines.yaml"), []byte("default: head\nmachines:\n  - {name: head, url: \"http://"+head.addr+"\"}\n  - {name: periph, url: \"http://"+periph.addr+"\"}\n"), 0o600))
	client = append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir, "NEXUS_SCHEDULER__URL=")
	return head, periph, client
}

func runClient(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	must(t, err)
	return string(out), 0
}

// One client reaches two daemons: --machine picks one, --machine all lists both with a MACHINE
// column, and a machine that is down is a row, not a failure.
func TestClientOverTwoMachines(t *testing.T) {
	head, periph, env := twoMachines(t)
	if code, out := periph.API("POST", "/v1/jobs", jobDoc("far1", ram16, 0)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	periph.WaitJob("far1", "done")

	out, code := runClient(t, env, "list", "--machine", "all")
	if code != 0 || !strings.Contains(out, "MACHINE") || !strings.Contains(out, "far1") || !strings.Contains(out, "head ") && !strings.Contains(out, "head\t") {
		t.Fatalf("list --machine all: %d\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "far1") && !strings.HasPrefix(line, "periph") {
			t.Errorf("far1 is the periph's job, but the row says: %q", line)
		}
	}
	if out, code := runClient(t, env, "list"); code != 0 || strings.Contains(out, "far1") {
		t.Errorf("the default machine (head) has no far1: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "--machine", "periph", "list"); code != 0 || !strings.Contains(out, "far1") {
		t.Errorf("--machine periph: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "status", "--machine", "periph"); code != 0 || !strings.Contains(out, `"machine": "periph-box"`) {
		t.Errorf("status --machine periph: %d\n%s", code, out)
	}
	out, code = runClient(t, env, "machines")
	if code != 0 || strings.Count(out, "up") < 2 || !strings.Contains(out, "head") {
		t.Errorf("machines: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"status", "--machine", "all"}, {"resources", "--machine", "all"}, {"usage", "--machine", "all"}} {
		if out, code := runClient(t, env, args...); code != 0 || !strings.Contains(out, "periph") {
			t.Errorf("%v: %d\n%s", args, code, out)
		}
	}
	if out, code := runClient(t, env, "cancel", "x", "--machine", "all"); code == 0 || !strings.Contains(out, "list, status, usage and resources only") {
		t.Errorf("a write with all: %d %s", code, out)
	}

	periph.Stop()
	out, code = runClient(t, env, "list", "--machine", "all")
	if code != 0 || !strings.Contains(out, "DOWN") || !strings.Contains(out, "periph") {
		t.Errorf("list with periph down: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "--machine", "periph", "list"); code == 0 || !strings.Contains(out, "not reachable") {
		t.Errorf("--machine periph while down: %d %s", code, out)
	}
	_ = head
}

// One MCP bridge serves both daemons: the machines tool lists them with their health, a tool
// takes a machine argument, and a machine that is down is a tool error.
func TestMCPOverTwoMachines(t *testing.T) {
	head, periph, env := twoMachines(t)
	if code, out := periph.API("POST", "/v1/jobs", jobDoc("far2", ram16, 0)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	periph.WaitJob("far2", "done")
	m := head.StartMCPEnv(env)

	list := m.Request("tools/list", nil)
	tools, _ := list["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, x := range tools {
		tool := x.(map[string]any)
		names[tool["name"].(string)] = true
		props, _ := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if props["machine"] == nil && tool["name"] != "machines" {
			t.Errorf("tool %v has no machine argument", tool["name"])
		}
	}
	if !names["machines"] || !names["queue_status"] || !names["job_list"] {
		t.Fatalf("tools: %v", names)
	}

	res, text, isErr := m.Tool("machines", nil)
	if isErr || !strings.Contains(text, "periph") {
		t.Fatalf("machines: %v %s", isErr, text)
	}
	rows, _ := res["machines"].([]any)
	if len(rows) != 2 {
		t.Fatalf("machines: %s", text)
	}
	for _, r := range rows {
		if r.(map[string]any)["health"] != "up" {
			t.Errorf("health: %v", r)
		}
	}
	if got, _, _ := m.Tool("queue_status", nil); got["machine"] != "head-box" {
		t.Errorf("default machine: %v", got["machine"])
	}
	if got, _, _ := m.Tool("queue_status", map[string]any{"machine": "periph"}); got["machine"] != "periph-box" {
		t.Errorf("machine periph: %v", got["machine"])
	}
	if got, _, _ := m.Tool("job_list", map[string]any{"machine": "periph"}); !strings.Contains(toJSON(got), "far2") {
		t.Errorf("job_list on periph: %v", got)
	}
	if got, _, _ := m.Tool("job_list", nil); strings.Contains(toJSON(got), "far2") {
		t.Errorf("job_list on head must not have far2: %v", got)
	}
	if _, text, isErr := m.Tool("queue_status", map[string]any{"machine": "nope"}); !isErr || !strings.Contains(text, "known: head, periph") {
		t.Errorf("unknown machine: %v %s", isErr, text)
	}
	periph.Stop()
	res, _, _ = m.Tool("machines", nil)
	down := 0
	for _, r := range res["machines"].([]any) {
		if strings.HasPrefix(r.(map[string]any)["health"].(string), "down: ") {
			down++
		}
	}
	if down != 1 {
		t.Errorf("machines with periph down: %v", res)
	}
	if got, _, _ := m.Tool("queue_status", nil); got["machine"] != "head-box" {
		t.Errorf("the default machine still answers: %v", got)
	}
}

// The page's route to a peer: GET /v1/peers lists the peers with their health, the peer's own
// API is forwarded, a write is refused, and a daemon never forwards twice.
func TestPeerProxyOverTwoDaemons(t *testing.T) {
	head, periph, _ := twoMachines(t)
	if code, out := periph.API("POST", "/v1/jobs", jobDoc("far3", ram16, 0)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	periph.WaitJob("far3", "done")

	code, got := head.API("GET", "/v1/peers", "")
	rows, _ := got["peers"].([]any)
	if code != 200 || got["self"] != "head-box" || got["allow_write"] != false || len(rows) != 2 {
		t.Fatalf("GET /v1/peers: %d %v", code, got)
	}
	byName := map[string]map[string]any{}
	for _, r := range rows {
		byName[r.(map[string]any)["name"].(string)] = r.(map[string]any)
	}
	if byName["periph"]["health"] != "up" || byName["periph"]["machine"] != "periph-box" || !strings.HasPrefix(byName["spare"]["health"].(string), "down: ") {
		t.Errorf("peers: %v", byName)
	}
	if code, q := head.API("GET", "/v1/peers/periph/v1/queue", ""); code != 200 || q["machine"] != "periph-box" {
		t.Errorf("forwarded queue: %d %v", code, q)
	}
	if code, jobs := head.API("GET", "/v1/peers/periph/v1/jobs", ""); code != 200 || !strings.Contains(toJSON(jobs), "far3") {
		t.Errorf("forwarded jobs: %d %v", code, jobs)
	}
	if code, out := head.API("POST", "/v1/peers/periph/v1/jobs/far3/cancel", ""); code != 403 || !strings.Contains(toJSON(out), "read-only") {
		t.Errorf("a write through the proxy: %d %v", code, out)
	}
	if code, _ := head.API("GET", "/v1/peers/periph/v1/daemon/stop", ""); code != 403 {
		t.Errorf("daemon route: %d", code)
	}
	if code, _ := head.API("GET", "/v1/peers/spare/v1/queue", ""); code != 502 {
		t.Errorf("a peer that is down: %d", code)
	}
	if code, _ := head.API("GET", "/v1/peers/nobody/v1/queue", ""); code != 404 {
		t.Errorf("an unknown peer: %d", code)
	}
	// forwarded once: the peer, which has no peers, answers its own /v1/peers with an empty
	// list, but a request that carries the via header is refused by either daemon
	req, _ := http.NewRequest("GET", "http://"+head.addr+"/v1/peers/periph/v1/queue", nil)
	req.Header.Set("X-Nexus-Via", "elsewhere")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("a request that was forwarded already: %d", resp.StatusCode)
	}
}

// labeledMachines is twoMachines with labels: the daemons say role (head, peripheral) and
// link, machines.yaml says rack for both (a fallback that still counts when a daemon is down).
func labeledMachines(t *testing.T) (head, periph *Daemon, client []string) {
	t.Helper()
	head, periph = NewDaemonDir(t), NewDaemonDir(t)
	head.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=head-box")
	head.SetEnv("NEXUS_SCHEDULER__MACHINE__LABELS__ROLE=head")
	periph.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=periph-box")
	periph.SetEnv("NEXUS_SCHEDULER__MACHINE__LABELS__ROLE=peripheral")
	periph.SetEnv("NEXUS_SCHEDULER__MACHINE__LABELS__LINK=usb4")
	periph.Start()
	head.Start()
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "nexus"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "nexus", "machines.yaml"), []byte("default: head\nmachines:\n  - {name: head, url: \"http://"+head.addr+"\", labels: {rack: a1, role: ignored}}\n  - {name: periph, url: \"http://"+periph.addr+"\", labels: {rack: a1}}\n"), 0o600))
	client = append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir, "NEXUS_SCHEDULER__URL=")
	return head, periph, client
}

// --selector picks machines by their labels: the daemons' own labels win over machines.yaml,
// list and status take every match, a verb that needs one machine refuses several, nothing
// matching says what the machines are labeled, and a machine that is down is judged by the
// labels of the file.
func TestClientSelectorOverTwoMachines(t *testing.T) {
	_, periph, env := labeledMachines(t)
	if code, out := periph.API("POST", "/v1/jobs", jobDoc("sel1", ram16, 0)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	periph.WaitJob("sel1", "done")

	out, code := runClient(t, env, "machines")
	if code != 0 || !strings.Contains(out, "LABELS") || !strings.Contains(out, "rack=a1,role=head") || !strings.Contains(out, "link=usb4,rack=a1,role=peripheral") {
		t.Fatalf("machines (the daemon's role wins over the file's): %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "role=peripheral", "list"); code != 0 || !strings.Contains(out, "sel1") || strings.Contains(out, "head") {
		t.Errorf("list -l role=peripheral: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "list", "--selector", "role=head"); code != 0 || strings.Contains(out, "sel1") || !strings.Contains(out, "head") {
		t.Errorf("list --selector role=head: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "rack=a1,role!=head,link in (usb4,eth)", "status"); code != 0 || !strings.Contains(out, "periph") || strings.Contains(out, "head ") {
		t.Errorf("status with a compound selector: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "rack=a1", "list"); code != 0 || !strings.Contains(out, "sel1") || !strings.Contains(out, "head") {
		t.Errorf("both machines match rack=a1: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "role=peripheral", "status", "sel1"); code != 0 || !strings.Contains(out, "sel1") {
		t.Errorf("status of a job on the one machine that matches: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "rack=a1", "status", "sel1"); code == 0 || !strings.Contains(out, "matches 2 machines (head, periph)") {
		t.Errorf("a job id with two matches: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "rack=a1", "cancel", "sel1"); code == 0 || !strings.Contains(out, "matches 2 machines (head, periph)") {
		t.Errorf("a write with two matches: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "role=spare", "list"); code == 0 || !strings.Contains(out, "no machine matches") || !strings.Contains(out, "periph [link=usb4,rack=a1,role=peripheral]") {
		t.Errorf("no match: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "role in (", "list"); code == 0 || !strings.Contains(out, "position") {
		t.Errorf("a selector that does not parse: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "rack=a1", "--machine", "head", "list"); code == 0 || !strings.Contains(out, "not both") {
		t.Errorf("--selector with --machine: %d\n%s", code, out)
	}

	periph.Stop()
	out, code = runClient(t, env, "-l", "rack=a1", "list")
	if code != 0 || !strings.Contains(out, "DOWN") || !strings.Contains(out, "periph") {
		t.Errorf("list -l rack=a1 with periph down: %d\n%s", code, out)
	}
	if out, code := runClient(t, env, "-l", "role=peripheral", "list"); code == 0 || !strings.Contains(out, "no machine matches") {
		t.Errorf("the role label is the daemon's, so it is unknown while it is down: %d\n%s", code, out)
	}
}

// The MCP bridge takes a selector where a tool takes a machine, and the machines tool filters.
func TestMCPSelectorOverTwoMachines(t *testing.T) {
	head, periph, env := labeledMachines(t)
	m := head.StartMCPEnv(env)
	list := m.Request("tools/list", nil)
	for _, x := range list["result"].(map[string]any)["tools"].([]any) {
		tool := x.(map[string]any)
		props, _ := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if props["selector"] == nil {
			t.Errorf("tool %v has no selector argument", tool["name"])
		}
	}
	if got, _, _ := m.Tool("queue_status", map[string]any{"selector": "role=peripheral"}); got["machine"] != "periph-box" {
		t.Errorf("selector role=peripheral: %v", got["machine"])
	}
	if got, _, _ := m.Tool("queue_status", map[string]any{"selector": "role!=peripheral"}); got["machine"] != "head-box" {
		t.Errorf("selector role!=peripheral: %v", got["machine"])
	}
	if _, text, isErr := m.Tool("queue_status", map[string]any{"selector": "rack=a1"}); !isErr || !strings.Contains(text, "matches 2 machines (head, periph)") {
		t.Errorf("two matches: %v %s", isErr, text)
	}
	if _, text, isErr := m.Tool("queue_status", map[string]any{"selector": "role=none"}); !isErr || !strings.Contains(text, "no machine matches") {
		t.Errorf("no match: %v %s", isErr, text)
	}
	if _, text, isErr := m.Tool("queue_status", map[string]any{"selector": "role=head", "machine": "head"}); !isErr || !strings.Contains(text, "not both") {
		t.Errorf("both: %v %s", isErr, text)
	}
	res, text, isErr := m.Tool("machines", map[string]any{"selector": "link"})
	rows, _ := res["machines"].([]any)
	if isErr || len(rows) != 1 || rows[0].(map[string]any)["name"] != "periph" {
		t.Errorf("machines with a selector: %v %s", isErr, text)
	}
	_ = periph
}
