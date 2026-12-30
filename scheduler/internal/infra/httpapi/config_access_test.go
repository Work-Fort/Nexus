// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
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
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// newConfigAccessAPI serves the job, config and MCP routes behind the real authorization with
// synthetic identities: a job-only client, an unrelated reader, a delegated profile editor and
// a node admin. /mcp is open by acl, so the tools rely on the service's own checks.
func newConfigAccessAPI(t *testing.T) *scopeAPI {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
		"nexus": [
			{"principals": ["jobonly"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["app"]}},
			{"principals": ["unrelated"], "capabilities": ["vm:read"]},
			{"principals": ["delegate"], "capabilities": ["build:profile"]},
			{"principals": ["operator"], "capabilities": ["node:operate"]},
			{"principals": ["admin"], "capabilities": ["node:admin"]}
		]}`))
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
		"app": testkit.BuildProfile("/srv/git/demo.git", 8)}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: pol, BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second},
		service.Deps{Store: store, Machine: mach, Log: log, AuthPolicy: authz.Provider(policy), Bundles: bundles.New(t.TempDir(), 0),
			Workspaces: &workspace.Root{Dir: pol.Builds.WorkspaceRoot, IsRAMFunc: func(string) (bool, error) { return true, nil }}})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	httpapi.RegisterConfigStore(mux, svc)
	mux.Handle("/mcp", mcpapi.NewHandler(svc, "test"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: "apikey"}
		if p.Subject == "" {
			p = auth.Principal{Subject: "loopback", AuthMethod: "loopback"}
		}
		if ok, why := pe.Evaluate(p, r.Method, r.URL.Path); !ok {
			http.Error(w, why, http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	return &scopeAPI{t: t, srv: srv, store: store}
}

var configReadPaths = []string{
	"/v1/config",
	"/v1/config/tools",
	"/v1/config/engines",
	"/v1/config/cluster-links",
	"/v1/config/baseline",
	"/v1/config/gpu-clocks",
	"/v1/config/cluster",
	"/v1/config/peers",
	"/v1/config/listen",
	"/v1/config/builds",
	"/v1/config/memory",
	"/v1/config/cloud_pools",
	"/v1/config/exec",
}

func TestConfigReadsNeedNodeAdmin(t *testing.T) {
	a := newConfigAccessAPI(t)
	for _, c := range []struct {
		as      string
		config  bool // may read the operator configuration
		profile bool // may read the build profiles
	}{
		{"jobonly", false, false},
		{"unrelated", false, false},
		{"operator", false, false},
		{"delegate", false, true},
		{"admin", true, true},
		{"", true, true}, // the local host
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, path := range configReadPaths {
				code, body := a.do(c.as, method, path, "")
				if c.config && code != http.StatusOK {
					t.Errorf("%s %s as %q: %d %s, want 200", method, path, c.as, code, body)
				}
				if !c.config && code != http.StatusUnauthorized {
					t.Errorf("%s %s as %q: %d %s, want it refused", method, path, c.as, code, body)
				}
			}
			code, body := a.do(c.as, method, "/v1/config/builds/profiles", "")
			if c.profile && code != http.StatusOK {
				t.Errorf("%s profiles as %q: %d %s, want 200", method, c.as, code, body)
			}
			if !c.profile && code != http.StatusUnauthorized {
				t.Errorf("%s profiles as %q: %d %s, want it refused", method, c.as, code, body)
			}
			if code, _ := a.do(c.as, method, "/v1/config/builds/profiles/app", ""); !c.profile && code != http.StatusUnauthorized {
				t.Errorf("%s profile app as %q: %d, want it refused", method, c.as, code)
			}
		}

		// The equivalent MCP tool: /mcp is open by acl, so the service must refuse it.
		failed, text := a.tool(c.as, "config_get", map[string]any{})
		if c.config && failed {
			t.Errorf("config_get as %q: %s, want the configuration", c.as, text)
		}
		if !c.config && (!failed || !strings.Contains(text, "node:admin")) {
			t.Errorf("config_get as %q: %s, want a refusal naming node:admin", c.as, text)
		}
		for _, tool := range []struct {
			name string
			args map[string]any
		}{
			{"config_tool_delete", map[string]any{"name": "nothing"}},
			{"config_engine_delete", map[string]any{"name": "nothing"}},
		} {
			failed, text := a.tool(c.as, tool.name, tool.args)
			if !c.config && (!failed || !strings.Contains(text, "node:admin")) {
				t.Errorf("%s as %q: %s, want a refusal naming node:admin", tool.name, c.as, text)
			}
			if c.config && strings.Contains(text, "node:admin") {
				t.Errorf("%s as %q: %s, want it allowed", tool.name, c.as, text)
			}
		}
	}
}

// A job-only client keeps its own job: submitting within its scope and reading it back.
func TestConfigLockdownKeepsJobOnlyJobs(t *testing.T) {
	a := newConfigAccessAPI(t)
	code, body := a.do("jobonly", http.MethodPost, "/v1/jobs", `{"build":{"profile":"app","repo":"demo","ref":"main"}}`)
	if code > 201 {
		t.Fatalf("submit as jobonly: %d %s", code, body)
	}
	var job struct {
		ID    string `json:"id"`
		Owner string `json:"owner"`
	}
	if err := json.Unmarshal([]byte(body), &job); err != nil || job.ID == "" || job.Owner != "jobonly" {
		t.Fatalf("submit as jobonly: %s (%v)", body, err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if code, body := a.do("jobonly", method, "/v1/jobs/"+job.ID, ""); code != http.StatusOK {
			t.Errorf("%s own job: %d %s", method, code, body)
		}
	}
	if code, body := a.do("jobonly", http.MethodGet, "/v1/jobs", ""); code != http.StatusOK || !strings.Contains(body, job.ID) {
		t.Errorf("list own jobs: %d %s", code, body)
	}
	if failed, text := a.tool("jobonly", "job_get", map[string]any{"id": job.ID}); failed {
		t.Errorf("job_get own job: %s", text)
	}
}
