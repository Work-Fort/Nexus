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

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	mcpapi "github.com/Work-Fort/Nexus/scheduler/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// scopeAPI serves the job, bundle and MCP routes behind the real authorization. The caller is
// the identity in the header As, or the local host without one.
type scopeAPI struct {
	t     *testing.T
	srv   *httptest.Server
	store domain.Store
	svc   *service.Service
}

func newScopeAPI(t *testing.T) *scopeAPI {
	t.Helper()
	return newScopeAPIPolicy(t, `{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
		"nexus": [
			{"principals": ["worker", "spaced name"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["app"]}},
			{"principals": ["ops"], "capabilities": ["build:submit"]}
		]}`)
}

func newScopeAPIPolicy(t *testing.T, rawPolicy string) *scopeAPI {
	t.Helper()
	return newScopeAPIOutputs(t, rawPolicy, "")
}

// newScopeAPIOutputs is newScopeAPIPolicy with the job results under outputsRoot ("": none),
// and the signed artifact link route reached without authentication, as auth.Middleware does.
func newScopeAPIOutputs(t *testing.T, rawPolicy, outputsRoot string) *scopeAPI {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(rawPolicy))
	if err != nil {
		t.Fatal(err)
	}
	policy := func() *auth.PolicyEngine { return pe }
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	pol := testkit.Policy(1)
	pol.Builds = &domain.BuildSettings{WorkspaceRoot: t.TempDir(), Slots: 1, Profiles: map[string]*domain.BuildProfile{
		"app": testkit.BuildProfile("/srv/git/demo.git", 8), "other": testkit.BuildProfile("/srv/git/demo.git", 8)}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	deps := service.Deps{Store: store, Machine: mach, Log: log, AuthPolicy: authz.Provider(policy), Bundles: bundles.New(t.TempDir(), 0),
		Workspaces: &workspace.Root{Dir: pol.Builds.WorkspaceRoot, IsRAMFunc: func(string) (bool, error) { return true, nil }}}
	if outputsRoot != "" {
		deps.Outputs = results.Outputs{Root: outputsRoot}
	}
	svc, _ := service.New(service.Config{Policy: pol, BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second}, deps)
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	httpapi.RegisterBundles(mux, svc)
	mux.Handle("/mcp", mcpapi.NewHandler(svc, "test"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, auth.ArtifactLinkPathPrefix) {
			mux.ServeHTTP(w, r)
			return
		}
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: "apikey"}
		if p.Subject == "" {
			p = auth.Principal{Subject: "loopback", AuthMethod: "loopback"}
		}
		if g := r.Header.Get("Groups"); g != "" {
			p.AuthMethod, p.Groups = "mtls", strings.Split(g, ",")
		}
		if ok, why := pe.Evaluate(p, r.Method, r.URL.Path); !ok {
			http.Error(w, why, http.StatusUnauthorized) // not 403, which the scope answers
			return
		}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	return &scopeAPI{t: t, srv: srv, store: store, svc: svc}
}

func (a *scopeAPI) do(as, method, path, body string) (int, string) {
	a.t.Helper()
	return a.doWith(as, method, path, body, nil)
}

// doWith is do with extra request headers ("Groups" makes the caller an mTLS principal in them).
func (a *scopeAPI) doWith(as, method, path, body string, headers map[string]string) (int, string) {
	a.t.Helper()
	req, _ := http.NewRequest(method, a.srv.URL+path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("As", as)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// tool calls an MCP tool and returns whether it failed, and its text.
func (a *scopeAPI) tool(as, name string, args map[string]any) (failed bool, text string) {
	a.t.Helper()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	code, body := a.do(as, "POST", "/mcp", string(raw))
	if i := strings.Index(body, "{"); i > 0 {
		body = body[i:] // an event stream
	}
	var out struct {
		Result *struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.NewDecoder(bytes.NewReader([]byte(body))).Decode(&out); err != nil || out.Result == nil || len(out.Result.Content) == 0 {
		a.t.Fatalf("%s as %s: %d %s", name, as, code, body)
	}
	return out.Result.IsError, out.Result.Content[0].Text
}

func (a *scopeAPI) state(id string, s domain.JobState) {
	a.t.Helper()
	if err := a.store.SetJobState(a.t.Context(), id, s); err != nil {
		a.t.Fatal(err)
	}
}

const (
	appBuild   = `"build":{"profile":"app","repo":"demo","ref":"main"}`
	otherBuild = `"build":{"profile":"other","repo":"demo","ref":"main"}`
	mainSteps  = `"server":"baseline","steps":[{"tool":"fake","args":["exp1"]}]`
)

func TestJobScopeSubmit(t *testing.T) {
	a := newScopeAPI(t)
	for _, c := range []struct {
		name, as, doc string
		ok            bool
		why           string
	}{
		{"listed profile", "worker", `{"owner":"worker",` + appBuild + `}`, true, ""},
		{"no owner", "worker", `{` + appBuild + `}`, true, ""},
		{"lower priority", "worker", `{"priority":-5,` + appBuild + `}`, true, ""},
		{"unlisted profile", "worker", `{` + otherBuild + `}`, false, "job_scope"},
		{"profile in another case", "worker", `{"build":{"Profile":"app","profile":"other","repo":"demo","ref":"main"}}`, false, "job_scope"},
		{"main lane", "worker", `{"owner":"worker",` + mainSteps + `}`, false, "build jobs"},
		{"background lane", "worker", `{"owner":"worker","lane":"background","steps":[]}`, false, "build jobs"},
		{"whole cluster", "worker", `{"owner":"worker","place":{"cluster":true},` + mainSteps + `}`, false, "whole cluster"},
		{"foreign owner", "worker", `{"owner":"ops",` + appBuild + `}`, false, "owner"},
		{"higher priority", "worker", `{"priority":1,` + appBuild + `}`, false, "priority"},
		{"identity that cannot be an owner", "spaced name", `{` + appBuild + `}`, false, "cannot own a job"},
		{"unlimited", "ops", `{"owner":"anyone","priority":9,` + otherBuild + `}`, true, ""},
		{"unlimited main lane", "ops", `{"owner":"anyone",` + mainSteps + `}`, true, ""},
		{"local host", "", `{"owner":"anyone","priority":9,` + otherBuild + `}`, true, ""},
	} {
		var doc map[string]any
		if err := json.Unmarshal([]byte(c.doc), &doc); err != nil {
			t.Fatal(err)
		}
		owner := `"owner":"worker"`
		if c.as != "worker" {
			owner = `"owner":"anyone"`
		}
		for _, path := range []string{"/v1/jobs/validate", "/v1/jobs?dry_run=true", "/v1/jobs/render", "/v1/jobs"} {
			code, body := a.do(c.as, "POST", path, c.doc)
			switch {
			case !c.ok && (code != 403 || !strings.Contains(body, c.why)):
				t.Errorf("%s: %s: %d %s, want 403 about %q", c.name, path, code, body, c.why)
			case c.ok && (code == 403 || (path != "/v1/jobs/render" && (code > 201 || !strings.Contains(body, owner)))):
				t.Errorf("%s: %s: %d %s, want it taken with %s", c.name, path, code, body, owner)
			}
		}
		for _, tool := range []string{"job_validate", "job_render", "job_submit"} {
			failed, text := a.tool(c.as, tool, map[string]any{"job": doc})
			switch {
			case !c.ok && (!failed || !strings.Contains(text, c.why)):
				t.Errorf("%s: %s: %s, want a refusal about %q", c.name, tool, text, c.why)
			case c.ok && (strings.Contains(text, "forbidden") || (tool != "job_render" && (failed || !strings.Contains(text, owner)))):
				t.Errorf("%s: %s: %s, want it taken with %s", c.name, tool, text, owner)
			}
		}
	}

	build := func(as, profile string, extra ...string) (bool, string) {
		args := map[string]any{"profile": profile, "repo": "demo", "ref": "main"}
		if len(extra) > 0 {
			args["owner"] = extra[0]
		}
		return a.tool(as, "build_submit", args)
	}
	if failed, text := build("worker", "app"); failed || !strings.Contains(text, `"owner":"worker"`) {
		t.Errorf("build_submit without an owner: %s", text)
	}
	if failed, text := build("worker", "other"); !failed || !strings.Contains(text, "job_scope") {
		t.Errorf("build_submit of an unlisted profile: %s", text)
	}
	if failed, text := build("worker", "app", "ops"); !failed || !strings.Contains(text, "owner") {
		t.Errorf("build_submit for another owner: %s", text)
	}
	if failed, text := build("ops", "app"); !failed || !strings.Contains(text, "owner: a short name") {
		t.Errorf("build_submit without an owner by an unlimited caller: %s", text)
	}
}

func TestJobScopeControl(t *testing.T) {
	a := newScopeAPI(t)
	for _, doc := range []string{
		`{"id":"own","owner":"worker",` + appBuild + `}`,
		`{"id":"own2","owner":"worker",` + appBuild + `}`,
		`{"id":"foreign","owner":"ops",` + appBuild + `}`,
		`{"id":"unlisted","owner":"worker",` + otherBuild + `}`,
		`{"id":"main","owner":"worker",` + mainSteps + `}`,
	} {
		if code, body := a.do("", "POST", "/v1/jobs", doc); code != 201 {
			t.Fatalf("submit: %d %s", code, body)
		}
	}
	for _, id := range []string{"foreign", "unlisted", "main"} {
		for _, action := range []string{"cancel", "pause", "resume", "requeue"} {
			if code, body := a.do("worker", "POST", "/v1/jobs/"+id+"/"+action, ""); code != 403 || !strings.Contains(body, "your own build jobs") {
				t.Errorf("%s %s: %d %s", action, id, code, body)
			}
			if failed, text := a.tool("worker", "job_"+action, map[string]any{"id": id}); !failed || !strings.Contains(text, "your own build jobs") {
				t.Errorf("job_%s %s: %s", action, id, text)
			}
		}
	}
	// own jobs: the refusals that remain are about the job's state
	for _, action := range []string{"pause", "resume", "requeue"} {
		if code, body := a.do("worker", "POST", "/v1/jobs/own/"+action, ""); code != 409 {
			t.Errorf("%s a pending own job: %d %s", action, code, body)
		}
		if _, text := a.tool("worker", "job_"+action, map[string]any{"id": "own"}); strings.Contains(text, "forbidden") {
			t.Errorf("job_%s a pending own job: %s", action, text)
		}
	}
	// not even an own job may be put ahead of others
	for path, body := range map[string]string{"priority": `{"priority":-1}`, "move": `{"to":"top"}`} {
		method := map[string]string{"priority": "PUT", "move": "POST"}[path]
		if code, out := a.do("worker", method, "/v1/jobs/own/"+path, body); code != 403 {
			t.Errorf("%s: %d %s", path, code, out)
		}
		if code, out := a.do("ops", method, "/v1/jobs/own/"+path, body); code != 200 {
			t.Errorf("%s by an unlimited caller: %d %s", path, code, out)
		}
	}
	for tool, args := range map[string]map[string]any{"job_reprioritize": {"id": "own", "priority": -1}, "job_move": {"id": "own", "to": "top"}} {
		if failed, text := a.tool("worker", tool, args); !failed || !strings.Contains(text, "forbidden") {
			t.Errorf("%s: %s", tool, text)
		}
	}
	if code, body := a.do("worker", "POST", "/v1/jobs/own/cancel", ""); code != 200 {
		t.Errorf("cancel an own job: %d %s", code, body)
	}
	if failed, text := a.tool("worker", "job_cancel", map[string]any{"id": "own2"}); failed {
		t.Errorf("job_cancel of an own job: %s", text)
	}
	// the jobs here were submitted without authentication: controlling one is no right to read
	// it, so the answer holds only its id and state
	if code, body := a.do("worker", "POST", "/v1/jobs/own/requeue", ""); code != 201 || !strings.Contains(body, `"retry_of":"own"`) || strings.Contains(body, `"owner":"worker"`) {
		t.Errorf("requeue an own job: %d %s", code, body)
	}
	a.state("own2", domain.JobPaused)
	if code, body := a.do("worker", "POST", "/v1/jobs/own2/resume", ""); code != 200 {
		t.Errorf("resume an own job: %d %s", code, body)
	}
	// a job_scope does not open other submitters' jobs to reading (nor does the owner)
	if code, body := a.do("worker", "GET", "/v1/jobs/foreign", ""); code != 403 {
		t.Errorf("read another submitter's job: %d %s", code, body)
	}
	if code, body := a.do("ops", "POST", "/v1/jobs/unlisted/cancel", ""); code != 200 {
		t.Errorf("cancel by an unlimited caller: %d %s", code, body)
	}
}

func TestJobScopeBundles(t *testing.T) {
	a := newScopeAPI(t)
	for _, c := range []struct{ method, path string }{
		{"PUT", "/v1/bundles/b?filename=run.sh"},
		{"PUT", "/v1/bundles/b?extract=true"},
		{"POST", "/v1/bundles/b/sync"},
		{"DELETE", "/v1/bundles/b"},
	} {
		if code, body := a.do("worker", c.method, c.path, ""); code != 403 || !strings.Contains(body, "bundles") {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	if code, body := a.do("ops", "PUT", "/v1/bundles/b?filename=run.sh", "x"); code != 200 {
		t.Errorf("by an unlimited caller: %d %s", code, body)
	}
	if code, body := a.do("worker", "GET", "/v1/bundles/b", ""); code != 200 {
		t.Errorf("read: %d %s", code, body)
	}
}
