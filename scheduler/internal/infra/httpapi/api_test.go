package httpapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// newTestAPI serves the REST routes over an in-memory store and a fake machine whose unit
// is the baseline. No runner is started: these tests are about the HTTP side.
func newTestAPI(t *testing.T) *httptest.Server {
	t.Helper()
	var store domain.Store
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	store = s
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	var mach domain.Machine
	if mach, err = machine.NewFake(dir); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: store, Machine: mach, Log: log})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewServer(httpapi.WithMiddleware(mux, log))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	return srv
}

func call(t *testing.T, srv *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader([]byte(body)))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

const job = `{"id":"j1","owner":"research","priority":3,"server":{"flags":{"--cache-ram-bytes":"17179869184"}},"steps":[{"tool":"fake","args":["exp1"]}]}`

func TestSubmitGetListReprioritizeCancel(t *testing.T) {
	srv := newTestAPI(t)
	if code, _ := call(t, srv, "GET", "/v1/health", ""); code != 200 {
		t.Fatalf("health %d", code)
	}
	code, out := call(t, srv, "POST", "/v1/jobs", job)
	if code != 201 || out["id"] != "j1" || out["state"] != "pending" || out["priority"] != 3.0 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if code, _ := call(t, srv, "POST", "/v1/jobs", job); code != 409 {
		t.Errorf("duplicate id: %d", code)
	}
	code, out = call(t, srv, "POST", "/v1/jobs", `{"owner":"research","steps":[{"tool":"fake","args":["exp3"]}]}`)
	assigned, _ := out["id"].(string)
	if code != 201 || !strings.HasPrefix(assigned, "job_") {
		t.Errorf("assigned id: %d %v", code, out["id"])
	}

	code, out = call(t, srv, "GET", "/v1/jobs/j1", "")
	spec, _ := out["spec"].(map[string]any)
	if code != 200 || spec["server"].(map[string]any)["flags"].(map[string]any)["--cache-ram-bytes"] != "17179869184" || out["spans"] == nil {
		t.Errorf("get: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/v1/jobs/nobody", ""); code != 404 {
		t.Errorf("unknown job: %d", code)
	}

	code, out = call(t, srv, "GET", "/v1/jobs?state=pending&owner=research&limit=1", "")
	jobs, _ := out["jobs"].([]any)
	if code != 200 || out["total"] != 2.0 || len(jobs) != 1 || jobs[0].(map[string]any)["id"] != "j1" || jobs[0].(map[string]any)["server"] != "variant" {
		t.Errorf("list: %d %v", code, out)
	}
	if code, out := call(t, srv, "GET", "/v1/jobs?state=done", ""); code != 200 || out["total"] != 0.0 {
		t.Errorf("list done: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/v1/jobs?state=sideways", ""); code != 422 {
		t.Errorf("bad state filter: %d", code)
	}

	if code, out := call(t, srv, "PUT", "/v1/jobs/"+assigned+"/priority", `{"priority":50}`); code != 200 || out["priority"] != 50.0 {
		t.Errorf("reprioritize: %d %v", code, out)
	}
	if _, out := call(t, srv, "GET", "/v1/jobs?limit=1", ""); out["jobs"].([]any)[0].(map[string]any)["id"] != assigned {
		t.Error("the list does not show the queue in run order after a reprioritize")
	}
	if code, _ := call(t, srv, "PUT", "/v1/jobs/j1/priority", `{"priority":101}`); code != 422 {
		t.Errorf("priority out of range: %d", code)
	}
	if code, out := call(t, srv, "POST", "/v1/jobs/j1/cancel", ""); code != 200 || out["state"] != "cancelled" {
		t.Errorf("cancel: %d %v", code, out)
	}
	if code, _ := call(t, srv, "POST", "/v1/jobs/j1/cancel", ""); code != 409 {
		t.Errorf("cancel twice: %d", code)
	}
	if code, _ := call(t, srv, "PUT", "/v1/jobs/j1/priority", `{"priority":1}`); code != 409 {
		t.Errorf("reprioritize a finished job: %d", code)
	}
}

func TestHostileJobsGet422WithEveryProblem(t *testing.T) {
	srv := newTestAPI(t)
	for _, path := range []string{"/v1/jobs", "/v1/jobs/validate", "/v1/jobs/render"} {
		code, out := call(t, srv, "POST", path, `{"owner":"a b","server":{"flags":{"--a":"$(id)"}},"steps":[{"tool":"bash","args":[]}]}`)
		errs, _ := out["errors"].([]any)
		if code != 422 || len(errs) != 3 {
			t.Errorf("%s: %d with %d problems: %v", path, code, len(errs), out)
		}
		if code, _ := call(t, srv, "POST", path, `{not json`); code != 422 {
			t.Errorf("%s: malformed JSON: %d", path, code)
		}
	}
	if _, out := call(t, srv, "GET", "/v1/jobs", ""); out["total"] != 0.0 {
		t.Error("a rejected job was stored")
	}
}

func TestValidateRenderFormatAndQueue(t *testing.T) {
	srv := newTestAPI(t)
	code, out := call(t, srv, "POST", "/v1/jobs/validate", job)
	if code != 200 || out["valid"] != true || out["job"].(map[string]any)["guards"].(map[string]any)["step_timeout_min"] != 180.0 {
		t.Errorf("validate: %d %v", code, out)
	}
	code, out = call(t, srv, "POST", "/v1/jobs/render", job)
	diff, _ := out["diff"].(string)
	if code != 200 || !strings.Contains(diff, "+100:   --cache-ram-bytes 17179869184") || !strings.Contains(out["unit"].(string), "Exec=gufo serve") {
		t.Errorf("render: %d diff %q", code, diff)
	}
	code, out = call(t, srv, "GET", "/v1/job-format", "")
	if code != 200 || out["tools"].(map[string]any)["fake"] == nil || out["priority_range"].([]any)[1] != 100.0 {
		t.Errorf("job format: %d", code)
	}
	code, out = call(t, srv, "GET", "/v1/queue", "")
	if code != 200 || out["paused"] != false || out["installed"] != "baseline" {
		t.Errorf("queue: %d %v", code, out)
	}
	if code, out := call(t, srv, "POST", "/v1/queue/pause", ""); code != 200 || out["paused"] != true {
		t.Errorf("pause: %d %v", code, out)
	}
	if code, out := call(t, srv, "POST", "/v1/queue/resume", ""); code != 200 || out["paused"] != false {
		t.Errorf("resume: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/openapi.json", ""); code != 200 {
		t.Errorf("openapi: %d", code)
	}
}
