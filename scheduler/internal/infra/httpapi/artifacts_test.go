package httpapi_test

import (
	"context"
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
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// newArtifactsAPI serves the routes with builds on and builds.serve_artifacts as given. Build
// job b1 kept one artifact (and a file beside it that it did not record); j1 is not a build.
func newArtifactsAPI(t *testing.T, serve bool) (*httptest.Server, string) {
	t.Helper()
	return newArtifactsAPIOn(t, serve, httptest.NewServer, "BINARY\x00")
}

// newArtifactsAPIOn is newArtifactsAPI on a server start makes, with the artifact's content.
func newArtifactsAPIOn(t *testing.T, serve bool, start func(http.Handler) *httptest.Server, content string) (*httptest.Server, string) {
	t.Helper()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	fake := t.TempDir()
	base, sha := testkit.Baseline(t)
	_ = os.WriteFile(filepath.Join(fake, "gufo.container"), []byte(base), 0o600)
	mach, err := machine.NewFake(fake)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pol := testkit.Policy(1)
	pol.Builds = &domain.BuildSettings{WorkspaceRoot: t.TempDir(), Slots: 1, ServeArtifacts: serve,
		Profiles: map[string]*domain.BuildProfile{"app": testkit.BuildProfile("/srv/git/demo.git", 8)}}
	pol.Memory = &domain.MemorySettings{CapacityGiB: 64}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: pol, BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800, ResultsRoot: root, IdlePoll: time.Second},
		service.Deps{Store: store, Machine: mach, Log: log, Outputs: results.Outputs{Root: root},
			Workspaces: &workspace.Root{Dir: pol.Builds.WorkspaceRoot, IsRAMFunc: func(string) (bool, error) { return true, nil }}})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := start(httpapi.WithMiddleware(mux, log))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	for _, doc := range []string{`{"id":"b1","owner":"o","build":{"profile":"app","repo":"demo","ref":"main"}}`, job} {
		if code, body := call(t, srv, "POST", "/v1/jobs", doc); code != 201 {
			t.Fatalf("submit %d %s", code, body)
		}
	}
	art := filepath.Join(root, "b1", "artifacts", "target", "release")
	_ = os.MkdirAll(art, 0o700)
	_ = os.WriteFile(filepath.Join(art, "cli"), []byte(content), 0o600)
	_ = os.WriteFile(filepath.Join(art, "other"), []byte("not recorded"), 0o600)
	j, _ := store.GetJob(context.Background(), "b1")
	j.Run.Build = &domain.BuildRun{Commit: strings.Repeat("a", 40), ArtifactBytes: int64(len(content)),
		Artifacts: []domain.Artifact{{Name: "target/release/cli", Bytes: int64(len(content)), SHA256: domain.SHA256Text(content)}}}
	_ = store.UpdateJob(context.Background(), j)
	return srv, root
}

func getBody(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// With builds.serve_artifacts off the artifact endpoints answer 403; on, the list has the
// record and a recorded artifact is sent as bytes with its digest, while a name the job did
// not record, a path that leaves the directory and a job that is not a build are refused.
func TestArtifactRoutes(t *testing.T) {
	off, _ := newArtifactsAPI(t, false)
	for _, p := range []string{"/v1/jobs/b1/artifacts", "/v1/jobs/b1/artifacts/content?name=target/release/cli"} {
		if resp, body := getBody(t, off.URL+p); resp.StatusCode != 403 || !strings.Contains(body, "builds.serve_artifacts") {
			t.Errorf("%s with the switch off: %d %s", p, resp.StatusCode, body)
		}
	}
	srv, _ := newArtifactsAPI(t, true)
	resp, body := getBody(t, srv.URL+"/v1/jobs/b1/artifacts")
	if resp.StatusCode != 200 || !strings.Contains(body, `"name":"target/release/cli"`) || !strings.Contains(body, `"bytes":7`) {
		t.Errorf("list: %d %s", resp.StatusCode, body)
	}
	resp, body = getBody(t, srv.URL+"/v1/jobs/b1/artifacts/content?name=target/release/cli")
	if resp.StatusCode != 200 || body != "BINARY\x00" || resp.Header.Get("Content-Type") != "application/octet-stream" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Artifact-SHA256") != domain.SHA256Text("BINARY\x00") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), `attachment; filename="cli"`) {
		t.Errorf("download: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	for name, want := range map[string]int{"target/release/other": 404, "../../j1/01-fake.log": 404, "/etc/passwd": 404} {
		if resp, _ := getBody(t, srv.URL+"/v1/jobs/b1/artifacts/content?name="+name); resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, want)
		}
	}
	if resp, _ := getBody(t, srv.URL+"/v1/jobs/j1/artifacts"); resp.StatusCode != 409 {
		t.Errorf("a job that is not a build: %d", resp.StatusCode)
	}
}

// A download that takes longer than the server's WriteTimeout (a slow link) is not cut off,
// also when the client accepts gzip and the answer passes the compression middleware.
func TestArtifactDownloadOutlastsWriteTimeout(t *testing.T) {
	content := strings.Repeat("0123456789abcdef", 256) // 4 KiB, sent 256 bytes per 15 ms: ~240 ms
	start := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.Config.WriteTimeout = 80 * time.Millisecond
		s.Listener = httpapi.TrickleListener(s.Listener, 256, 15*time.Millisecond)
		s.Start()
		return s
	}
	srv, _ := newArtifactsAPIOn(t, true, start, content)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/jobs/b1/artifacts/content?name=target/release/cli", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	began := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("download: %d %v %v after %v", resp.StatusCode, err, resp.Header, time.Since(began))
	}
	if domain.SHA256Text(string(b)) != domain.SHA256Text(content) || resp.Header.Get("X-Artifact-SHA256") != domain.SHA256Text(content) {
		t.Fatalf("got %d of %d bytes", len(b), len(content))
	}
	if time.Since(began) < 80*time.Millisecond {
		t.Fatalf("the download did not outlast the write timeout (%v): the test proves nothing", time.Since(began))
	}
}

// GET /v1/claims says the room in each pool, the build slots and the pending jobs of each
// lane; POST /v1/claims with a job checks it and adds what it would claim here, and refuses
// a job the machine would refuse.
func TestClaimsRoutes(t *testing.T) {
	srv, _ := newArtifactsAPI(t, false)
	code, body := rawCall(t, srv, "GET", "/v1/claims", "")
	if code != 200 {
		t.Fatalf("GET: %d %s", code, body)
	}
	for _, want := range []string{`"models":{"limit_gib":64,"claimed_gib":0,"free_gib":64}`, `"builds":{"limit_gib":64,"claimed_gib":0,"free_gib":64}`,
		`"build_slots":1`, `"builds_running":0`, `"pending":{"background":0,"build":1,"main":1}`, `"quiet_hold":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /v1/claims has no %s: %s", want, body)
		}
	}
	if strings.Contains(body, `"job"`) {
		t.Errorf("GET with a job: %s", body)
	}
	code, body = rawCall(t, srv, "POST", "/v1/claims", `{"owner":"o","build":{"profile":"app","repo":"demo","ref":"main"}}`)
	if code != 200 || !strings.Contains(body, `"job":{"lane":"build","pool":"builds","gib":8}`) {
		t.Errorf("POST a build: %d %s", code, body)
	}
	code, body = rawCall(t, srv, "POST", "/v1/claims", job)
	if code != 200 || !strings.Contains(body, `"job":{"lane":"main","pool":"models","gib":0}`) {
		t.Errorf("POST a main job: %d %s", code, body)
	}
	if code, body = rawCall(t, srv, "POST", "/v1/claims", `{"owner":"o","build":{"profile":"nope","repo":"demo","ref":"main"}}`); code < 400 {
		t.Errorf("POST a build of an unknown profile: %d %s", code, body)
	}
	if _, list := rawCall(t, srv, "GET", "/v1/jobs", ""); !strings.Contains(list, `"total":2`) {
		t.Errorf("POST /v1/claims stored a job: %s", list)
	}
}

func rawCall(t *testing.T, srv *httptest.Server, method, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
