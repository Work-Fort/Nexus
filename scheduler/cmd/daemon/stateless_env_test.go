// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	"github.com/Work-Fort/Nexus/internal/cloudstage/stager"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudbackend"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gitmem"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// testSchema makes an empty schema in the test database and returns a URL that uses it.
func testSchema(t *testing.T) (db *sql.DB, schema, dsn string) {
	t.Helper()
	base := os.Getenv("NEXUS_DB")
	if !strings.HasPrefix(base, "postgres://") && !strings.HasPrefix(base, "postgresql://") {
		if os.Getenv("REQUIRE_POSTGRES") != "" {
			t.Fatal("REQUIRE_POSTGRES is set but NEXUS_DB is not a postgres:// URL")
		}
		t.Skip("NEXUS_DB is not a postgres:// URL")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("NEXUS_DB is not a valid URL") // the error would include the password
	}
	if db, err = sql.Open("pgx", base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	schema = "daemon_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + schema + " CASCADE") })
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return db, schema, u.String()
}

// provider is the fake cloud with hooks around a submission.
type provider struct {
	*cloudfake.Runtime
	// afterRun runs once the provider has the task, before the broker gets the answer, and
	// its error is the answer (nil: none).
	mu       sync.Mutex
	afterRun func(ctx context.Context) error
}

func (p *provider) Run(ctx context.Context, s rootdomain.WorkloadSpec) (rootdomain.WorkloadHandle, error) {
	h, err := p.Runtime.Run(ctx, s)
	p.mu.Lock()
	hook := p.afterRun
	p.afterRun = nil
	p.mu.Unlock()
	if err == nil && hook != nil {
		if err := hook(ctx); err != nil {
			return nil, err
		}
	}
	return h, err
}

// onSubmit sets the hook of the next submission.
func (p *provider) onSubmit(f func(ctx context.Context) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.afterRun = f
}

// cloudEnv is what outlives a stateless broker: its database, the provider, the object store
// and a git server. Brokers are started on it with start.
type cloudEnv struct {
	t      *testing.T
	db     *sql.DB
	schema string
	dsn    string
	rt     *provider
	st     *cloudfake.Store
	repo   string // https URL
	commit string
	dir    string // for the tests' own files, writable
	seeded bool   // the database has the pool
	gate   string // a directory: the steps wait for files made here
}

// ciScript is what the steps of the profile run, in the checkout: it prints, waits for the
// test, and leaves outputs and a span.
const ciScript = `set -eu
step=$1 gate=$2
echo "$step starts"
i=0
while [ ! -e "$gate/$step" ]; do sleep 0.05; i=$((i+1)); [ $i -lt 2000 ] || exit 9; done
cat "$gate/$step"
mkdir -p target/release "$NEXUS_ARTIFACTS/reports" "$NEXUS_ARTIFACTS/$step/spans"
cp data.txt target/release/cli
echo "<ok/>" > "$NEXUS_ARTIFACTS/reports/$step.xml"
echo '{"wall_s": 1.5, "count": 7}' > "$NEXUS_ARTIFACTS/$step/spans/main.json"
echo "$step ends"
`

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newCloudEnv(t *testing.T) *cloudEnv {
	t.Helper()
	db, schema, dsn := testSchema(t)
	e := &cloudEnv{t: t, db: db, schema: schema, dsn: dsn, rt: &provider{Runtime: cloudfake.NewRuntime("test")}, st: cloudfake.NewStore(), dir: t.TempDir()}
	e.gate = filepath.Join(e.dir, "gate")
	work, repos := filepath.Join(e.dir, "work"), filepath.Join(e.dir, "repos")
	for _, d := range []string{e.gate, work, repos} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{"ci.sh": ciScript, "data.txt": "cloud-built-bin!"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git(t, work, "init", "-q", "-b", "main")
	git(t, work, "add", ".")
	git(t, work, "commit", "-q", "-m", "demo")
	e.commit = git(t, work, "rev-parse", "HEAD")
	git(t, e.dir, "clone", "-q", "--bare", work, filepath.Join(repos, "demo.git"))
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(&cgi.Handler{Path: gitBin, Args: []string{"http-backend"}, Dir: repos,
		Env: []string{"GIT_PROJECT_ROOT=" + repos, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"}, Stderr: io.Discard})
	t.Cleanup(srv.Close)
	e.repo = srv.URL + "/demo.git"
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	oldBackends, oldSource := cloudBackends, sourceArchiver
	cloudBackends = func(*cloudbackend.Factory) steprun.CloudBackendFactory {
		return func(name string, _ *domain.CloudPool) (steprun.CloudBackend, bool) {
			return steprun.CloudBackend{Runtime: e.rt, Store: e.st}, name == "test"
		}
	}
	sourceArchiver = func() domain.SourceArchiver { return gitmem.Git{CABundle: ca} }
	t.Cleanup(func() { cloudBackends, sourceArchiver = oldBackends, oldSource })
	return e
}

const testDigest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// config is the configuration file of a broker that serves on addr.
func (e *cloudEnv) config(addr, extra string) string {
	return fmt.Sprintf(`scheduler:
  stateless: true
  local_workloads: false
  listen: [%q]
  db: %q
  log_level: error
  cloud_logs: {segment_kib: 64, max_backlog_mib: 4}
  outputs: {serve: true}
  machine: {kind: local}
  baseline: {manage: false}
  memory: {capacity_gib: 64}
  builds:
    serve_artifacts: true
    profiles:
      app:
        repos: {demo: %q}
        refs: ["^main$"]
        params: {package: {default: cli, values: [cli]}}
        image: registry.example.com/team/app%s
        runtime: "cloud:test"
        memory_gib: 2
        timeout_min: 10
        artifacts: ["target/release/{package}"]
        steps:
          - {name: build, argv: [sh, ci.sh, build, %q]}
          - {name: test, argv: [sh, ci.sh, test, %q]}
%s`, addr, e.dsn, e.repo, testDigest, e.gate, e.gate, extra)
}

const testPool = `{"test":{"account":"main","provider":"aws-batch","max_concurrent":4,"max_job_minutes":120,"poll_seconds":1,"adopt_wait_seconds":30,
"limits":{"vcpus":16,"memory_gib":64,"gpus":0,"disk_gib":100},"image_prefixes":["registry.example.com/team/"],
"stager_image":"registry.example.com/team/stager` + testDigest + `","staging":{"kind":"s3","bucket":"b","prefix":"nexus/"},
"aws_batch":{"job_queue":"q","platform":"fargate","execution_role_arn":"arn:aws:iam::123456789012:role/exec","log_group":"/nexus/jobs"}}}`

// broker is a running daemon.
type broker struct {
	e    *cloudEnv
	url  string
	stop context.CancelFunc
	done chan error
}

// startSelfHosted runs a broker that keeps everything in e.dir: SQLite and plain files.
func (e *cloudEnv) startSelfHosted() *broker {
	e.t.Helper()
	return e.run(func(addr string) string {
		return strings.NewReplacer("  stateless: true\n", fmt.Sprintf("  results_root: %q\n", filepath.Join(e.dir, "results")),
			fmt.Sprintf("%q", e.dsn), fmt.Sprintf("%q", filepath.Join(e.dir, "self.db")),
			fmt.Sprintf("%q", e.repo), fmt.Sprintf("%q", filepath.Join(e.dir, "repos", "demo.git")),
			"  builds:\n", fmt.Sprintf("  runner: {step_launch: child}\n  builds:\n    workspace_root: %q\n", filepath.Join(e.dir, "ws")),
		).Replace(e.config(addr, ""))
	})
}

// start runs a stateless broker; extra is added to its configuration.
func (e *cloudEnv) start(extra string) *broker {
	e.t.Helper()
	return e.run(func(addr string) string { return e.config(addr, extra) })
}

// run runs a broker until the test ends or its stop is called. It does not wait for it.
func (e *cloudEnv) run(text func(addr string) string) *broker {
	e.t.Helper()
	addr := heldTCPAddr(e.t)
	path := filepath.Join(e.dir, "config-"+uuid.NewString()+".yaml")
	if err := os.WriteFile(path, []byte(text(addr)), 0o600); err != nil {
		e.t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		e.t.Fatal(err)
	}
	if !e.seeded { // a profile names the pool, so the database has it before the first start
		e.seeded = true
		store, _, err := infra.Open(e.t.Context(), cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			e.t.Fatal(err)
		}
		if err := errors.Join(store.PutConfigSection(e.t.Context(), domain.ConfigSectionCloudPools, json.RawMessage(testPool)), store.Close()); err != nil {
			e.t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &broker{e: e, url: "http://" + addr, stop: cancel, done: make(chan error, 1)}
	go func() { b.done <- RunWithOptions(ctx, cfg, "test", Options{ConfigPath: path}) }()
	e.t.Cleanup(func() {
		cancel()
		select {
		case <-b.done:
		case <-time.After(30 * time.Second):
			e.t.Error("a broker did not stop")
		}
	})
	return b
}

// halt stops the broker and waits for its end.
func (b *broker) halt() error {
	b.e.t.Helper()
	b.stop()
	return b.ended()
}

// ended waits for the broker's own end.
func (b *broker) ended() error {
	b.e.t.Helper()
	select {
	case err := <-b.done:
		b.done <- nil // for the cleanup
		return err
	case <-time.After(30 * time.Second):
		b.e.t.Fatal("the broker did not end")
		return nil
	}
}

// waitFor polls until ok, for at most 60 seconds.
func (e *cloudEnv) waitFor(what string, ok func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	e.t.Fatalf("timed out waiting until %s", what)
}

// ready waits until the broker leads and answers.
func (b *broker) ready() {
	b.e.t.Helper()
	b.e.waitFor("the broker is healthy", func() bool {
		select {
		case err := <-b.done:
			b.done <- err
			b.e.t.Fatalf("the broker ended: %v", err)
		default:
		}
		code, _, _ := b.call("GET", "/v1/health", "", "")
		return code == http.StatusOK
	})
}

// call makes a request, as the holder of key when one is given.
func (b *broker) call(method, path, key, body string) (int, string, http.Header) {
	req, err := http.NewRequest(method, b.url+path, strings.NewReader(body))
	if err != nil {
		b.e.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return 0, err.Error(), nil
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error(), nil
	}
	return resp.StatusCode, string(raw), resp.Header
}

// must is call that fails the test unless it is answered with 2xx.
func (b *broker) must(method, path, key, body string) string {
	b.e.t.Helper()
	code, out, _ := b.call(method, path, key, body)
	if code/100 != 2 {
		b.e.t.Fatalf("%s %s = %d %s", method, path, code, out)
	}
	return out
}

func (b *broker) submit(id, key string) {
	b.e.t.Helper()
	b.must("POST", "/v1/jobs", key, fmt.Sprintf(`{"id":%q,"owner":"agent","build":{"profile":"app","repo":"demo","ref":"main"}}`, id))
}

// state is a job's state, "" when it cannot be read.
func (b *broker) state(id string) string {
	code, body, _ := b.call("GET", "/v1/jobs/"+id, "", "")
	var j struct {
		State string `json:"state"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &j) != nil {
		return ""
	}
	return j.State
}

func (b *broker) waitDone(id string) {
	b.e.t.Helper()
	b.e.waitFor(id+" has ended", func() bool {
		s := b.state(id)
		return s == "done" || s == "failed" || s == "cancelled"
	})
	if s := b.state(id); s != "done" {
		b.e.t.Fatalf("%s is %s: %s", id, s, b.must("GET", "/v1/jobs/"+id, "", ""))
	}
}

// stepLog reads the log of the step "build" or "test", which come after the fetch.
func (b *broker) stepLog(id, step string) string {
	step = map[string]string{"build": "2", "test": "3"}[step]
	_, body, _ := b.call("GET", "/v1/jobs/"+id+"/steps/"+step+"/log?bytes=1048576", "", "")
	return body
}

// openGate lets a step go on and print text.
func (e *cloudEnv) openGate(step, text string) {
	e.t.Helper()
	tmp := filepath.Join(e.gate, "."+step)
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(e.gate, step)); err != nil {
		e.t.Fatal(err)
	}
}

// signedTransport answers the store's pre-signed URLs: the only way a worker reaches it.
type signedTransport struct{ st *cloudfake.Store }

func (s signedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	answer := func(code int, b []byte) *http.Response {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: r}
	}
	if r.Method == http.MethodGet {
		b, err := s.st.GetSigned(r.URL.String())
		if err != nil {
			return answer(http.StatusForbidden, []byte(err.Error())), nil
		}
		return answer(http.StatusOK, b), nil
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	for {
		part, err := mr.NextPart()
		if err != nil {
			return nil, fmt.Errorf("upload without a file: %w", err)
		}
		if part.FormName() != "file" {
			continue
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		if err := s.st.PostSigned(rootdomain.SignedUpload{URL: r.URL.String()}, b); err != nil {
			return answer(http.StatusForbidden, []byte(err.Error())), nil
		}
		return answer(http.StatusNoContent, nil), nil
	}
}

// taskLog is the worker's output: whole lines go to the provider's log.
type taskLog struct {
	mu   sync.Mutex
	rt   *cloudfake.Runtime
	task string
	rest []byte
}

func (l *taskLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rest = append(l.rest, p...)
	if i := bytes.LastIndexByte(l.rest, '\n'); i >= 0 {
		if err := l.rt.AppendLog(l.task, strings.Split(string(l.rest[:i]), "\n")...); err != nil {
			return 0, err
		}
		l.rest = append([]byte(nil), l.rest[i+1:]...)
	}
	return len(p), nil
}

// worker runs the n-th submitted task (from 1) as an ephemeral worker does: the real stager,
// with a disk of its own and nothing but the signed URLs. It returns at once.
func (e *cloudEnv) worker(n int) {
	e.t.Helper()
	root, err := os.MkdirTemp(e.dir, "worker-")
	if err != nil {
		e.t.Fatal(err)
	}
	ended := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(func() { cancel(); <-ended })
	go func() {
		defer close(ended)
		for len(e.rt.Submissions()) < n {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		spec := e.rt.Submissions()[n-1]
		manifest := ""
		for _, kv := range spec.Env {
			if v, ok := strings.CutPrefix(kv, cloudstage.ManifestEnv+"="); ok {
				manifest = v
			}
		}
		_ = e.rt.Start(spec.ID)
		s := &stager.Stager{Root: root, Client: &http.Client{Transport: signedTransport{e.st}}, Now: time.Now,
			Out: &taskLog{rt: e.rt.Runtime, task: spec.ID}, StopGrace: time.Second}
		code := s.Init(ctx, manifest)
		if code == 0 {
			code = s.Run(ctx)
		}
		_ = e.rt.Finish(spec.ID, rootdomain.ExitRecord{ExitCode: code})
	}()
}

// dropLeader ends the database session that holds the leader lock, as a failover does.
func (e *cloudEnv) dropLeader() {
	e.t.Helper()
	// the key of this schema's leader lock: other tests may have brokers on the same database
	sum := sha256.Sum256([]byte("nexus-scheduler/leader/" + e.schema))
	var ended bool
	if err := e.db.QueryRow(`SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND (classid::bigint << 32 | objid::bigint) = $1`, int64(binary.BigEndian.Uint64(sum[:8]))).Scan(&ended); err != nil || !ended {
		e.t.Fatalf("end the leader's session: %v, %v", ended, err)
	}
}

// count is the one number a query on this schema's tables gives; %s is the schema.
func (e *cloudEnv) count(query string, args ...any) int64 {
	e.t.Helper()
	var n int64
	if err := e.db.QueryRow(strings.ReplaceAll(query, "%s", e.schema), args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

var errNoAnswer = errors.New("connection reset before the answer")
