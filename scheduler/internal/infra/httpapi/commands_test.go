// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

type commandsEnv struct {
	svc   *service.Service
	store domain.Store
	mux   *http.ServeMux
}

func newCommandsEnv(t *testing.T, name string, rn *consensus.RaftNode) commandsEnv {
	t.Helper()
	dir := t.TempDir()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	deps := service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler)}
	if rn != nil {
		deps.Raft = rn
	}
	svc, _ := service.New(service.Config{
		MachineName: name, Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4,
		BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second,
	}, deps)
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	return commandsEnv{svc: svc, store: store, mux: mux}
}

func fetch(t *testing.T, h http.Handler, path string, header http.Header) (*http.Response, []byte) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

var commandNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func TestCommandsManifestIsAValidV1Manifest(t *testing.T) {
	env := newCommandsEnv(t, "", nil)
	resp, body := fetch(t, env.mux, "/v1/commands", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("status %d, content-type %q, cache-control %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
	}
	if len(body) > 64<<10 {
		t.Fatalf("manifest is %d bytes", len(body))
	}
	var m struct {
		Version  int              `json:"version"`
		Commands []map[string]any `json:"commands"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if m.Version != 1 || len(m.Commands) == 0 || len(m.Commands) > 32 {
		t.Fatalf("version %d with %d commands", m.Version, len(m.Commands))
	}
	byName := map[string]map[string]any{}
	for _, c := range m.Commands {
		name, _ := c["name"].(string)
		if !commandNameRE.MatchString(name) {
			t.Errorf("command name %q", name)
		}
		switch name {
		case "help", "me", "status":
			t.Errorf("manifest declares reserved command %q", name)
		}
		for _, key := range []string{"kind", "endpoint", "route", "body"} {
			if _, ok := c[key]; ok {
				t.Errorf("%s carries the flat key %q", name, key)
			}
		}
		action, ok := c["action"].(map[string]any)
		if !ok {
			t.Errorf("%s: action is not an object: %v", name, c["action"])
			continue
		}
		for _, key := range []string{"endpoint", "route"} {
			if p, ok := action[key].(string); ok && (!strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "..") || strings.Contains(p, "://")) {
				t.Errorf("%s %s %q is not a safe relative path", name, key, p)
			}
		}
		if p, ok := c["completions_endpoint"].(string); ok && (!strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
			strings.ContainsAny(p, "?#\\%") || strings.Contains(p, "..") || strings.Contains(p, "{arg}") || strings.Contains(p, "://")) {
			t.Errorf("%s completions_endpoint %q is not a safe service-relative path", name, p)
		}
		if _, ok := c["shareable"].(bool); !ok {
			t.Errorf("%s: shareable is not written explicitly", name)
		}
		byName[name] = c
	}
	// the slash menu shows the app name beside each command, so descriptions leave it out
	for name, want := range map[string]string{
		"cluster":  "See machines and waiting jobs",
		"machines": "See machines and hardware",
		"job":      "Open a job",
		"vm":       "Open a MicroVM",
	} {
		if got := byName[name]["description"]; got != want {
			t.Errorf("%s description = %q, want %q", name, got, want)
		}
	}
	cl := byName["cluster"]
	clAction, _ := cl["action"].(map[string]any)
	if cl["usage"] != "/cluster" || cl["requires_arg"] != nil || cl["shareable"] != true ||
		len(clAction) != 2 || clAction["kind"] != "markdown" || clAction["endpoint"] != "/v1/commands/cluster" {
		t.Errorf("cluster: %v", cl)
	}
	mc := byName["machines"]
	mcAction, _ := mc["action"].(map[string]any)
	if mc["usage"] != "/machines" || mc["requires_arg"] != nil || mc["shareable"] != false ||
		len(mcAction) != 2 || mcAction["kind"] != "navigate" || mcAction["route"] != "/machines" {
		t.Errorf("machines: %v", mc)
	}
	for name, ep := range map[string]string{"job": "/v1/commands/completions/jobs", "vm": "/v1/commands/completions/vms"} {
		c := byName[name]
		a, _ := c["action"].(map[string]any)
		if c["completions_endpoint"] != ep || c["requires_arg"] != true || c["shareable"] != false ||
			a["kind"] != "navigate" || !strings.HasSuffix(a["route"].(string), "/{arg}") {
			t.Errorf("%s: %v", name, c)
		}
	}
	// strict Proto round-trip
	var pm commonv1.SlashCommandManifest
	if err := wire.Unmarshal(body, &pm); err != nil {
		t.Fatal(err)
	}
	if again, err := wire.Marshal(&pm); err != nil || string(again) != strings.TrimSpace(string(body)) {
		t.Fatalf("manifest does not round-trip: %s vs %s (%v)", again, body, err)
	}
}

func clusterMarkdown(t *testing.T, h http.Handler) string {
	t.Helper()
	resp, body := fetch(t, h, "/v1/commands/cluster", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, content-type %q, cache-control %q: %s", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"), body)
	}
	if len(body) > 32<<10 {
		t.Fatalf("answer is %d bytes", len(body))
	}
	var out struct {
		Title     string `json:"title"`
		Body      string `json:"body"`
		Shareable bool   `json:"shareable"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Title != "Compute Cluster Status" || !out.Shareable || strings.TrimSpace(out.Body) == "" {
		t.Fatalf("answer: %+v", out)
	}
	return out.Body
}

func TestClusterCommandStandalone(t *testing.T) {
	env := newCommandsEnv(t, "", nil)
	md := clusterMarkdown(t, env.mux)
	for _, want := range []string{"`local`", "schedulable", "standalone", "**Running:** 0", "**Queued:** 0", "**Paused:** 0", "**State:** active"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

func TestClusterCommandWithoutAService(t *testing.T) {
	mux := http.NewServeMux()
	httpapi.Register(mux, nil, nil, "test")
	if md := clusterMarkdown(t, mux); !strings.Contains(md, "`local`") {
		t.Errorf("body: %s", md)
	}
}

func TestClusterCommandShowsCountsOnlyWithJobsCordonAndConsensus(t *testing.T) {
	dir := t.TempDir()
	rn, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:            "node-a",
		Role:          consensus.RoleVoter,
		Peers:         []consensus.PeerConfig{{ID: "node-a", Addr: "http://127.0.0.1:8377", Role: consensus.RoleVoter}},
		DBPath:        filepath.Join(dir, "raft.db"),
		UseClusterFSM: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rn.Close() })
	ctx := context.Background()
	if won, err := rn.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	env := newCommandsEnv(t, "node-a", rn)

	secrets := []string{"secret-title-xyz", "private-arg-abc", "hidden-owner-q"}
	for i, id := range []string{"j1", "j2", "j3"} {
		spec := `{"id":"` + id + `","owner":"` + secrets[2] + `","notes":"` + secrets[0] + `","labels":{"arg":"` + secrets[1] + `"},"steps":[{"tool":"fake","args":["exp1"]}]}`
		if _, err := env.svc.Submit(ctx, []byte(spec)); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	if err := env.store.SetJobState(ctx, "j1", domain.JobRunning); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.SetNodeCordon(ctx, true); err != nil {
		t.Fatal(err)
	}

	md := clusterMarkdown(t, env.mux)
	for _, want := range []string{"`node-a`", "cordoned", "leader", "**Running:** 1", "**Queued:** 2", "**Paused:** 0"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	for _, s := range append(secrets, "j1", "j2", "j3", "127.0.0.1") {
		if strings.Contains(md, s) {
			t.Errorf("body leaks %q:\n%s", s, md)
		}
	}
}

type commandKeys map[string]auth.Principal

func (k commandKeys) ValidateAPIKey(_ context.Context, raw string) (auth.Principal, error) {
	if p, ok := k[auth.HashAPIKey(raw)]; ok {
		return p, nil
	}
	return auth.Principal{}, auth.ErrInvalidAPIKey
}

func TestCommandsRoutesUnderAuth(t *testing.T) {
	env := newCommandsEnv(t, "", nil)
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	h := auth.Middleware(auth.MiddlewareConfig{
		RequireAuth: true,
		APIKeys:     commandKeys{hash: {Subject: "reader", AuthMethod: "apikey"}},
	}, env.mux)
	for _, path := range []string{"/v1/commands", "/v1/commands/cluster"} {
		if resp, _ := fetch(t, h, path, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without credentials: %d", path, resp.StatusCode)
		}
		if resp, body := fetch(t, h, path, http.Header{"Authorization": {"Bearer " + raw}}); resp.StatusCode != http.StatusOK {
			t.Errorf("%s as an authenticated reader: %d %s", path, resp.StatusCode, body)
		}
	}
}
