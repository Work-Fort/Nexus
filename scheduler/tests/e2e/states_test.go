package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (d *Daemon) slots(t *testing.T) int {
	t.Helper()
	resp, err := http.Get("http://localhost:" + strings.TrimSpace(d.Machine("port")) + "/props")
	if err != nil {
		return -1
	}
	defer func() { _ = resp.Body.Close() }()
	var p struct {
		TotalSlots int `json:"total_slots"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&p)
	return p.TotalSlots
}

func serving(state string) func(q map[string]any) bool {
	return func(q map[string]any) bool {
		return q["installed"] == "state" && q["installed_state"] == state && q["current_job"] == nil
	}
}

// States from a seed file, the command line, the REST API and MCP. The names are made up
// here: nothing about them is in the program.
func TestStatesEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	seedDir := filepath.Join(d.dir, "config", "nexus", "states.d")
	must(t, os.MkdirAll(seedDir, 0o700))
	must(t, os.WriteFile(filepath.Join(seedDir, "one.yaml"), []byte(`states:
  - name: front
    description: serving with eight slots
    server:
      flags:
        "--sessions": 8
default: front
`), 0o600))
	must(t, os.WriteFile(filepath.Join(seedDir, "broken.yaml"), []byte("states:\n  - name: bad one\n    server: baseline\n"), 0o600))
	d.Start()
	d.WaitQueue("the seeded default is installed", serving("front"))
	if n := d.slots(t); n != 8 {
		t.Errorf("%d slots under the seeded state", n)
	}
	if !strings.Contains(d.Log(), "seed file not used") || !strings.Contains(d.Log(), "broken.yaml") {
		t.Errorf("the broken seed file was not reported:\n%s", d.Log())
	}

	out, code := d.CLI("state", "list")
	if code != 0 || !strings.Contains(out, "front") || !strings.Contains(out, "default,installed,seed") || !strings.Contains(out, "when the queue's work ends: front") {
		t.Fatalf("state list: %d\n%s", code, out)
	}
	out, code = d.CLI("state", "show", "front")
	if code != 0 || !strings.Contains(out, "a seed; unchanged since") || !strings.Contains(out, "sha256       ") || !strings.Contains(out, "+") || !strings.Contains(out, "--sessions 8") || !strings.Contains(out, "slots        8") {
		t.Fatalf("state show: %d\n%s", code, out)
	}

	// a second state from a YAML file, applied by hand
	file := filepath.Join(d.dir, "back.yaml")
	must(t, os.WriteFile(file, []byte("description: serving with two slots\nserver:\n  flags:\n    \"--sessions\": 2\n"), 0o600))
	if out, code := d.CLI("state", "set", "back", file, "--by", "e2e"); code != 0 || !strings.Contains(out, "created back: 2 slots") {
		t.Fatalf("state set: %d %s", code, out)
	}
	if out, code := d.CLI("state", "apply", "back"); code != 0 || !strings.Contains(out, "applying back: the model server restarts now") || !strings.Contains(out, "returns to the default") {
		t.Fatalf("state apply: %d %s", code, out)
	}
	d.WaitQueue("the applied state is installed", serving("back"))
	if n := d.slots(t); n != 2 {
		t.Errorf("%d slots under the applied state", n)
	}
	time.Sleep(600 * time.Millisecond)
	if _, q := d.API("GET", "/v1/queue", ""); !serving("back")(q) || q["default_state"] != "front" || q["state_wanted"] != "back" {
		t.Errorf("the applied state did not stay: %v", q)
	}

	// a job takes the machine, on the baseline unit plus its own edits; then the default returns
	pid := runningStep(t, d, "s1", "--spans", "20", "--sleep", "0.2")
	if out, code := d.CLI("state", "apply", "back"); code == 0 || !strings.Contains(out, "a job is running") {
		t.Errorf("apply while a job runs: %d %s", code, out)
	}
	if code, _ := d.API("POST", "/v1/state/apply?name=back", ""); code != 409 {
		t.Errorf("apply while a job runs over REST: %d", code)
	}
	job := d.WaitJob("s1", "done", "failed")
	if props := job["run"].(map[string]any)["props"].(map[string]any); props["total_slots"] != 4.0 {
		t.Errorf("the job ran with %v slots: its edits apply to the baseline unit", props["total_slots"])
	}
	d.WaitQueue("back to the default", serving("front"))
	_ = pid

	// --when-idle during a job: once, when the queue empties
	runningStep(t, d, "s2", "--spans", "12", "--sleep", "0.2")
	if out, code := d.CLI("state", "apply", "back", "--when-idle"); code != 0 || !strings.Contains(out, "when the queue next empties") {
		t.Fatalf("apply --when-idle: %d %s", code, out)
	}
	d.WaitJob("s2", "done", "failed")
	d.WaitQueue("the state asked for when idle", serving("back"))

	// REST refusals
	if code, _ := d.API("DELETE", "/v1/states/front", ""); code != 409 {
		t.Errorf("removal of the default: %d", code)
	}
	if code, _ := d.API("PUT", "/v1/states/x1", `{"server":{"flags":{"--port":"1"}}}`); code != 422 {
		t.Errorf("a state with a protected flag: %d", code)
	}
	if code, _ := d.API("GET", "/v1/states/nobody", ""); code != 404 {
		t.Errorf("an unknown state: %d", code)
	}
	_, changes := d.API("GET", "/v1/state/changes?limit=100", "")
	if list, _ := changes["changes"].([]any); len(list) < 6 {
		t.Errorf("the log of state changes has %d lines", len(list))
	}

	// MCP
	m := d.StartMCP()
	list, text, isErr := m.Tool("state_list", nil)
	if isErr || list["total"] != 2.0 || list["default"] != "front" || list["installed"] != "back" || len(list["changes"].([]any)) == 0 {
		t.Fatalf("state_list: %v %s", list, text)
	}
	if r, text, isErr := m.Tool("state_set", map[string]any{"name": "third", "description": "three slots", "server": map[string]any{"flags": map[string]any{"--sessions": 3}}, "by": "agent"}); isErr || r["created"] != true {
		t.Fatalf("state_set: %v %s", r, text)
	}
	if code, body := d.API("PUT", "/v1/states/third", `{"server":{"flags":{"--port":"1"}}}`); code != 422 || body["title"] != "Unprocessable Entity" || body["detail"] != "invalid state" ||
		!strings.Contains(fmt.Sprint(body["errors"]), "--port may not be changed by a state") {
		t.Errorf("a refused state over REST: %d %v", code, body)
	}
	if _, text, isErr := m.Tool("state_set", map[string]any{"name": "third", "server": map[string]any{"unit": "x"}}); !isErr || !strings.Contains(text, "invalid state") {
		t.Errorf("state_set with a whole unit: %s", text)
	}
	if r, _, isErr := m.Tool("state_get", map[string]any{"name": "third"}); isErr || r["slots"] != 3.0 || !strings.Contains(r["diff"].(string), "--sessions 3") || len(r["sha256"].(string)) != 64 {
		t.Errorf("state_get: %v", r)
	}
	if r, text, isErr := m.Tool("state_set_default", map[string]any{"name": "third"}); isErr || r["default"] != "third" || r["restarts_now"] != false {
		t.Errorf("state_set_default: %v %s", r, text) // "back" was applied by hand and stays
	}
	if r, text, isErr := m.Tool("state_apply", map[string]any{"name": "third"}); isErr || r["applying"] != true {
		t.Fatalf("state_apply: %v %s", r, text)
	}
	d.WaitQueue("the state applied over MCP", serving("third"))
	if _, text, isErr := m.Tool("state_remove", map[string]any{"name": "third"}); !isErr || !strings.Contains(text, "default") {
		t.Errorf("state_remove of the default: %s", text)
	}
	if _, text, isErr := m.Tool("state_get", map[string]any{"name": "nobody"}); !isErr || !strings.Contains(text, "no such state") {
		t.Errorf("state_get of an unknown state: %s", text)
	}

	// no default, the baseline unit by hand, and the seeded state removed
	if out, code := d.CLI("state", "default", "--none"); code != 0 || !strings.Contains(out, "the baseline unit is restored") {
		t.Fatalf("state default --none: %d %s", code, out)
	}
	if out, code := d.CLI("state", "apply", "--baseline"); code != 0 || !strings.Contains(out, "the baseline unit") {
		t.Fatalf("state apply --baseline: %d %s", code, out)
	}
	d.WaitQueue("the baseline unit", baselineIdle)
	if out, code := d.CLI("state", "remove", "front"); code != 0 || !strings.Contains(out, "removed front") {
		t.Fatalf("state remove: %d %s", code, out)
	}

	// a restart reads the seed again: the removed state stays removed, no default comes back
	d.Stop()
	d.Start()
	time.Sleep(500 * time.Millisecond)
	if code, _ := d.API("GET", "/v1/states/front", ""); code != 404 {
		t.Errorf("the seed brought the removed state back: %d", code)
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["default_state"] != nil || q["installed"] != "baseline" {
		t.Errorf("after the restart: default %v, installed %v", q["default_state"], q["installed"])
	}
	// import --replace brings it back, with its default
	out, code = d.CLI("state", "import", filepath.Join(seedDir, "one.yaml"))
	if code != 0 || !strings.Contains(out, "skipped    front") || !strings.Contains(out, "removed through the API") {
		t.Errorf("state import: %d %s", code, out)
	}
	out, code = d.CLI("state", "import", "--replace", filepath.Join(seedDir, "one.yaml"))
	if code != 0 || !strings.Contains(out, "created    front") || !strings.Contains(out, "default was designated") {
		t.Fatalf("state import --replace: %d %s", code, out)
	}
	// the baseline unit was applied by hand, so it stays until the next job or another apply
	time.Sleep(400 * time.Millisecond)
	if _, q := d.API("GET", "/v1/queue", ""); q["installed"] != "baseline" || q["default_state"] != "front" || q["state_wanted"] != "-" {
		t.Errorf("after the import: %v", q)
	}
	if out, code := d.CLI("state", "default", "front"); code != 0 || !strings.Contains(out, "the baseline unit was applied by hand") {
		t.Errorf("state default: %d %s", code, out)
	}
	d.CLI("state", "apply", "front")
	d.WaitQueue("the imported default", serving("front"))
	if out, code := d.CLI("state", "log"); code != 0 || !strings.Contains(out, "installed") || !strings.Contains(out, "job s1") || !strings.Contains(out, "e2e") {
		t.Errorf("state log: %d\n%s", code, out)
	}
	if out, _ := d.CLI("status"); !strings.Contains(out, "front") {
		t.Errorf("status does not name the state:\n%s", out)
	}
}

// A database without states behaves as before: the baseline unit is restored.
func TestNoStatesListsAndRestores(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if out, code := d.CLI("state", "list"); code != 0 || !strings.Contains(out, "no states") {
		t.Errorf("state list: %d %s", code, out)
	}
	if code, list := d.API("GET", "/v1/states", ""); code != 200 || list["total"] != 0.0 || len(list["states"].([]any)) != 0 {
		t.Errorf("GET /v1/states: %d %v", code, list)
	}
	runningStep(t, d, "n1", "--spans", "3", "--sleep", "0.1")
	d.WaitJob("n1", "done")
	d.WaitQueue("baseline", baselineIdle)
}
