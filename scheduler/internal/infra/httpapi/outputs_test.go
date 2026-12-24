package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type outAPI struct {
	srv   *httptest.Server
	store domain.Store
	root  string
	logs  *syncBuf
	// connClosed gets one value each time the server closes a client connection; the server
	// closes it only after the handler on it has returned.
	connClosed chan struct{}
}

// newOutputsAPI serves the routes with outputs on or off. Job j1 has a step whose log and a
// result file exist; a secret lies beside the results root.
func newOutputsAPI(t *testing.T, serve bool, mutate func(*service.OutputsConfig)) *outAPI {
	t.Helper()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	fake := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(fake, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(fake)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	logs := &syncBuf{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	oc := service.OutputsConfig{Serve: serve, MaxReadBytes: 64, MaxTailLines: 3, MaxFollowers: 2, FollowIdle: 400 * time.Millisecond, FollowPoll: 20 * time.Millisecond}
	if mutate != nil {
		mutate(&oc)
	}
	svc, _ := service.New(service.Config{Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: root, IdlePoll: time.Second, Outputs: oc},
		service.Deps{Store: store, Machine: mach, Log: log, Outputs: results.Outputs{Root: root}})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewUnstartedServer(httpapi.WithMiddleware(mux, log))
	connClosed := make(chan struct{}, 256)
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			select {
			case connClosed <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	a := &outAPI{srv: srv, store: store, root: root, logs: logs, connClosed: connClosed}

	if code, _ := call(t, srv, "POST", "/v1/jobs", job); code != 201 {
		t.Fatalf("submit %d", code)
	}
	dir := filepath.Join(root, "j1")
	if err := os.MkdirAll(filepath.Join(dir, "01-fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	a.write(t, "j1/01-fake.log", "alpha\nbeta\ngamma\ndelta\nSECRETLINE\n")
	a.write(t, "j1/01-fake/progress.json", `{"done":1}`)
	a.write(t, "j1/blob.bin", "x\x00y")
	a.write(t, "secret.txt", "TOPSECRET")
	j, err := store.GetJob(context.Background(), "j1")
	if err != nil {
		t.Fatal(err)
	}
	j.Run.Steps = []domain.StepResult{{Name: "01-fake", Tool: "fake", Outcome: domain.OutcomeRunning, Log: filepath.Join(dir, "01-fake.log")}}
	if err := store.UpdateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *outAPI) write(t *testing.T, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(a.root, rel), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (a *outAPI) endStep(t *testing.T) {
	t.Helper()
	j, _ := a.store.GetJob(context.Background(), "j1")
	j.Run.Steps[0].Outcome = domain.OutcomeOK
	if err := a.store.UpdateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
}

func (a *outAPI) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(a.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestOutputsDisabledAnswerEverywhere(t *testing.T) {
	a := newOutputsAPI(t, false, nil)
	for _, p := range []string{
		"/v1/jobs/j1/steps/01-fake/log", "/v1/jobs/j1/steps/last/log?tail=2", "/v1/jobs/j1/steps/01-fake/log?follow=1",
		"/v1/jobs/j1/files", "/v1/jobs/j1/files?path=01-fake", "/v1/jobs/j1/files/content?path=01-fake.log",
	} {
		resp, body := a.get(t, p)
		if resp.StatusCode != 403 || !strings.Contains(body, "disabled by config") || strings.Contains(body, "alpha") {
			t.Errorf("%s: %d %s", p, resp.StatusCode, body)
		}
	}
	if _, out := call(t, a.srv, "GET", "/v1/queue", ""); out["outputs_enabled"] != false {
		t.Errorf("queue state says %v", out["outputs_enabled"])
	}
	// a switch on with no store behind it is off too
	if got := a.logs.String(); strings.Contains(got, "output read") {
		t.Errorf("a refused read was logged as a read: %s", got)
	}
}

func TestOutputsStepLog(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	resp, body := a.get(t, "/v1/jobs/j1/steps/01-fake/log")
	if resp.StatusCode != 200 || body != "alpha\nbeta\ngamma\ndelta\nSECRETLINE\n" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Output-Truncated") != "false" {
		t.Fatalf("whole: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if _, body := a.get(t, "/v1/jobs/j1/steps/1/log?tail=2"); body != "delta\nSECRETLINE\n" {
		t.Errorf("tail 2 by number: %q", body)
	}
	if _, body := a.get(t, "/v1/jobs/j1/steps/last/log?tail=100"); strings.Count(body, "\n") != 3 {
		t.Errorf("tail is cut to the cap of 3 lines: %q", body)
	}
	resp, body = a.get(t, "/v1/jobs/j1/steps/01-fake/log?bytes=8&offset=2")
	if body != "pha\nbeta" || resp.Header.Get("X-Output-Next") != "10" || resp.Header.Get("X-Output-Truncated") != "true" {
		t.Errorf("window: %q %v", body, resp.Header)
	}
	if resp, _ := a.get(t, "/v1/jobs/j1/steps/nope/log"); resp.StatusCode != 404 {
		t.Errorf("unknown step: %d", resp.StatusCode)
	}
	if resp, _ := a.get(t, "/v1/jobs/nojob/steps/1/log"); resp.StatusCode != 404 {
		t.Errorf("unknown job: %d", resp.StatusCode)
	}
	// the byte cap is 64: a bigger request is cut to it
	a.write(t, "j1/01-fake.log", strings.Repeat("0123456789\n", 20))
	resp, body = a.get(t, "/v1/jobs/j1/steps/1/log?bytes=100000")
	if len(body) != 64 || resp.Header.Get("X-Output-Truncated") != "true" {
		t.Errorf("cap: %d %v", len(body), resp.Header)
	}
}

func TestOutputsFiles(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	_, out := call(t, a.srv, "GET", "/v1/jobs/j1/files", "")
	names := map[string]string{}
	for _, e := range out["entries"].([]any) {
		m := e.(map[string]any)
		names[m["name"].(string)] = m["kind"].(string)
	}
	if out["kind"] != "dir" || names["01-fake"] != "dir" || names["01-fake.log"] != "file" || names["blob.bin"] != "file" {
		t.Fatalf("list: %v", out)
	}
	if _, out := call(t, a.srv, "GET", "/v1/jobs/j1/files?path=01-fake", ""); out["kind"] != "dir" || len(out["entries"].([]any)) != 1 {
		t.Errorf("sub: %v", out)
	}
	if _, out := call(t, a.srv, "GET", "/v1/jobs/j1/files?path=01-fake/progress.json", ""); out["kind"] != "file" || out["entry"] == nil {
		t.Errorf("file: %v", out)
	}
	if _, body := a.get(t, "/v1/jobs/j1/files/content?path=01-fake/progress.json"); body != `{"done":1}` {
		t.Errorf("content: %q", body)
	}
	if resp, _ := a.get(t, "/v1/jobs/j1/files/content?path=blob.bin"); resp.StatusCode != 415 {
		t.Errorf("binary: %d", resp.StatusCode)
	}
	resp, body := a.get(t, "/v1/jobs/j1/files/content?path=blob.bin&raw=1")
	if resp.StatusCode != 200 || body != "x\x00y" || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("raw: %d %q %s", resp.StatusCode, body, resp.Header.Get("Content-Type"))
	}
	if resp, _ := a.get(t, "/v1/jobs/j1/files/content?path=01-fake.log&decompress=1"); resp.StatusCode != 422 {
		t.Errorf("decompress a plain file: %d", resp.StatusCode)
	}
	if resp, _ := a.get(t, "/v1/jobs/j1/files/content"); resp.StatusCode != 422 {
		t.Errorf("no path: %d", resp.StatusCode)
	}
}

func TestOutputsRefuseEscapesOverHTTP(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	job := filepath.Join(a.root, "j1")
	if err := os.Symlink(filepath.Join(a.root, "secret.txt"), filepath.Join(job, "out-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a.root, filepath.Join(job, "out-dir")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(job, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"../secret.txt", "..%2Fsecret.txt", "%2e%2e/secret.txt", "01-fake/../../secret.txt", "/etc/passwd",
		filepath.Join(a.root, "secret.txt"), "out-link", "out-dir/secret.txt", "pipe", "01-fake", "..", "a%00b",
	} {
		q := "path=" + p
		if !strings.Contains(p, "%") {
			q = "path=" + url.QueryEscape(p)
		}
		for _, route := range []string{"/v1/jobs/j1/files/content?raw=1&", "/v1/jobs/j1/files?"} {
			resp, body := a.get(t, route+q)
			if resp.StatusCode == 200 && !(strings.HasSuffix(route, "files?") && p == "01-fake") || strings.Contains(body, "TOPSECRET") {
				t.Errorf("%s%s: %d %s", route, q, resp.StatusCode, body)
			}
		}
	}
	// a job id that is a path
	for _, id := range []string{"..", "%2e%2e", "j1%2F..%2Fj1", "j1%2F01-fake"} {
		if resp, body := a.get(t, "/v1/jobs/"+id+"/files/content?path=01-fake.log"); resp.StatusCode == 200 || strings.Contains(body, "alpha") {
			t.Errorf("job %s: %d", id, resp.StatusCode)
		}
	}
	// a step log that is a link out of the job's directory, and one stored outside it
	j, _ := a.store.GetJob(context.Background(), "j1")
	j.Run.Steps[0].Log = filepath.Join(a.root, "secret.txt")
	_ = a.store.UpdateJob(context.Background(), j)
	if resp, body := a.get(t, "/v1/jobs/j1/steps/1/log"); resp.StatusCode == 200 || strings.Contains(body, "TOPSECRET") {
		t.Errorf("a step log outside the job directory: %d %s", resp.StatusCode, body)
	}
	j.Run.Steps[0].Log = filepath.Join(job, "out-link")
	_ = a.store.UpdateJob(context.Background(), j)
	if resp, body := a.get(t, "/v1/jobs/j1/steps/1/log"); resp.StatusCode == 200 || strings.Contains(body, "TOPSECRET") {
		t.Errorf("a step log that is a link: %d %s", resp.StatusCode, body)
	}
}

func TestOutputsAuditLogsPathAndBytesNeverContent(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	a.get(t, "/v1/jobs/j1/steps/1/log?tail=1")
	a.get(t, "/v1/jobs/j1/files/content?path=01-fake/progress.json")
	a.get(t, "/v1/jobs/j1/files?path=01-fake")
	logged := a.logs.String()
	for _, want := range []string{`msg="output read"`, "job=j1", "kind=log", "path=01-fake.log", "bytes=11", "kind=file", "path=01-fake/progress.json", "bytes=10", "kind=list"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %q:\n%s", want, logged)
		}
	}
	for _, leak := range []string{"SECRETLINE", "done", "alpha"} {
		if strings.Contains(logged, leak) {
			t.Errorf("the log holds content %q:\n%s", leak, logged)
		}
	}
}

func TestOutputsFollow(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	resp, err := http.Get(a.srv.URL + "/v1/jobs/j1/steps/01-fake/log?follow=1&tail=1")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	defer func() { _ = resp.Body.Close() }()
	rd := bufio.NewReader(resp.Body)
	line := func() string {
		t.Helper()
		type r struct {
			s   string
			err error
		}
		ch := make(chan r, 1)
		go func() { s, err := rd.ReadString('\n'); ch <- r{s, err} }()
		select {
		case x := <-ch:
			return x.s
		case <-time.After(3 * time.Second):
			t.Fatal("no line from the follow")
			return ""
		}
	}
	if got := line(); got != "SECRETLINE\n" {
		t.Fatalf("first: %q", got)
	}
	f, _ := os.OpenFile(filepath.Join(a.root, "j1", "01-fake.log"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("more\n")
	_ = f.Close()
	if got := line(); got != "more\n" {
		t.Fatalf("grown: %q", got)
	}
	f, _ = os.OpenFile(filepath.Join(a.root, "j1", "01-fake.log"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("last\n")
	_ = f.Close()
	a.endStep(t) // the step ends: the follow reads to the end and stops
	if got := line(); got != "last\n" {
		t.Fatalf("last: %q", got)
	}
	rest, _ := io.ReadAll(rd)
	if len(rest) != 0 {
		t.Errorf("after the end: %q", rest)
	}
	time.Sleep(50 * time.Millisecond)
	if !strings.Contains(a.logs.String(), "kind=follow") {
		t.Errorf("the follow was not logged:\n%s", a.logs.String())
	}
}

func TestOutputsFollowEndsWhenIdle(t *testing.T) {
	a := newOutputsAPI(t, true, nil)
	// The follow must end by itself, not before the idle time. How much later it ends
	// depends on the machine's load, so there is no upper bound: the client's timeout is
	// a hang guard only, not a timing claim.
	client := &http.Client{Timeout: 60 * time.Second}
	start := time.Now()
	resp, err := client.Get(a.srv.URL + "/v1/jobs/j1/steps/1/log?follow=1&tail=1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("the idle follow did not end by itself: %v", err)
	}
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Errorf("the idle follow ended after %v, before the idle time", d)
	}
}

func TestOutputsFollowerCap(t *testing.T) {
	a := newOutputsAPI(t, true, func(c *service.OutputsConfig) { c.FollowIdle = 5 * time.Second })
	var open []*http.Response
	for i := 0; i < 2; i++ {
		resp, err := http.Get(a.srv.URL + "/v1/jobs/j1/steps/1/log?follow=1&tail=1")
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(err, resp)
		}
		open = append(open, resp)
	}
	if resp, _ := a.get(t, "/v1/jobs/j1/steps/1/log?follow=1"); resp.StatusCode != 429 {
		t.Errorf("third follower: %d", resp.StatusCode)
	}
	// a plain read is not a follower
	if resp, _ := a.get(t, "/v1/jobs/j1/steps/1/log"); resp.StatusCode != 200 {
		t.Errorf("plain read: %d", resp.StatusCode)
	}
	// The place is given back when a client leaves. The server closes the connection only
	// after the follow's handler has returned, and the handler gives the place back before
	// it returns, so once the connection is closed the next follower must be let in at once.
	// (A retry loop with a 3 s bound failed here in a loaded full-suite run.)
	for drained := false; !drained; {
		select {
		case <-a.connClosed:
		default:
			drained = true
		}
	}
	_ = open[0].Body.Close() // closes the connection: the body was not read to its end
	select {
	case <-a.connClosed:
	case <-time.After(30 * time.Second): // a hang guard only, not a timing claim
		t.Fatal("the server did not end the follow whose client left")
	}
	resp, err := http.Get(a.srv.URL + "/v1/jobs/j1/steps/1/log?follow=1&tail=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("the place was not given back: %d", resp.StatusCode)
	}
	_ = open[1].Body.Close()
}
