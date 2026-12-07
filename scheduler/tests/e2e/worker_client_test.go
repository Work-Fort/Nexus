package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The client and the MCP bridge over both machines of a job on two machines: the head's job
// with its worker line, and the peripheral's lease job linked back to the head's job.
func TestTwoMachineJobThroughTheClientAndMCP(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "nexus"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "nexus", "machines.yaml"), []byte("default: head\nmachines:\n  - {name: head, url: \"http://"+p.head.addr+"\"}\n  - {name: periph, url: \"http://"+p.periph.addr+"\"}\n"), 0o600))
	env := append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir, "NEXUS_SCHEDULER__URL=")

	p.submit("tm20", "60", "0.5")
	p.waitWorker("tm20", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm20", "running")

	// list --machine all: the head's job says where its worker is, the peripheral's row says whose lease it is
	out, code := runClient(t, env, "list", "--machine", "all")
	if code != 0 {
		t.Fatalf("list --machine all: %d\n%s", code, out)
	}
	var headRow, periphRow string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "head") && strings.Contains(line, "tm20"):
			headRow = line
		case strings.HasPrefix(line, "periph") && strings.Contains(line, "tm20.w"):
			periphRow = line
		}
	}
	if !strings.Contains(headRow, "worker on periph") {
		t.Errorf("the head's row: %q\n%s", headRow, out)
	}
	if !strings.Contains(periphRow, "lease for head-box/tm20") {
		t.Errorf("the peripheral's row: %q\n%s", periphRow, out)
	}

	// status of the head's job: the Worker line; of the lease job: whose it is and where to look
	out, _ = runClient(t, env, "status", "tm20")
	if !strings.Contains(out, "worker on periph: granted") || !strings.Contains(out, "lease tm20.w") || !strings.Contains(out, "holder head-box/tm20") {
		t.Errorf("status of the head's job:\n%s", out)
	}
	out, _ = runClient(t, env, "--machine", "periph", "status", "tm20.w")
	if !strings.Contains(out, "lease for job tm20 on head-box") || !strings.Contains(out, "--machine head-box status tm20") {
		t.Errorf("status of the lease job:\n%s", out)
	}
	out, code = runClient(t, env, "status", "--machine", "all")
	if code != 0 || !strings.Contains(out, "tm20.w") {
		t.Errorf("status --machine all: %d\n%s", code, out)
	}
	// a lease has no step to read a log of: the error says where the worker's journal is
	out, code = runClient(t, env, "--machine", "periph", "logs", "tm20.w")
	if code == 0 || !strings.Contains(out, "lease") {
		t.Errorf("logs of a lease job: %d\n%s", code, out)
	}

	m := p.head.StartMCPEnv(env)
	got, text, isErr := m.Tool("job_get", map[string]any{"id": "tm20"})
	if isErr || workerOf(got)["lease"] != "tm20.w" || workerOf(got)["peer"] != "periph" {
		t.Errorf("job_get of the head's job: %v %s", isErr, text)
	}
	got, text, isErr = m.Tool("job_get", map[string]any{"id": "tm20.w", "machine": "periph"})
	lf, _ := got["lease_for"].(map[string]any)
	if isErr || lf["machine"] != "head-box" || lf["job"] != "tm20" {
		t.Errorf("job_get of the lease job: %v lease_for %v\n%s", isErr, lf, text)
	}
	got, _, _ = m.Tool("queue_status", map[string]any{"machine": "periph"})
	if l, _ := got["lease"].(map[string]any); l["holder"] != "head-box/tm20" {
		t.Errorf("the peripheral's queue: %v", got["lease"])
	}
	p.head.API("POST", "/v1/jobs/tm20/cancel", "")
	p.head.WaitJob("tm20", "cancelled", "failed", "done")
	p.periph.WaitJob("tm20.w", "done", "failed", "cancelled")
}
