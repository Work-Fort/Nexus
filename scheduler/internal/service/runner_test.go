package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/netprobe"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const (
	ram16 = `{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}}`
	ram8  = `{"flags":{"--cache-ram-bytes":"8589934592"}}`
	base  = `"baseline"`
)

// recorder is a Notifier that keeps what it was given.
type recorder struct {
	mu    sync.Mutex
	posts []domain.Notification
}

func (r *recorder) Notify(_ context.Context, n domain.Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.posts = append(r.posts, n)
	return nil
}

func (r *recorder) all() []domain.Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.Notification{}, r.posts...)
}

func (r *recorder) titles() []string {
	var out []string
	for _, n := range r.all() {
		out = append(out, n.Title)
	}
	return out
}

// env is a scratch queue over a fake machine: a local directory as the test machine, a mock
// server as Gufo, the real step runner with a stand-in tool, and a recording notifier.
type env struct {
	policy  func() *auth.PolicyEngine // whose job_scope limits apply; nil: none
	t       *testing.T
	dir     string
	fake    string
	port    int
	baseSHA string
	cfg     service.Config
	store   domain.Store
	mach    domain.Machine
	gpu     domain.GPUClocker // nil: the feature is off
	note    *recorder
	svc     *service.Service
	runner  *service.Runner
	logs    *logBuffer
	marker  string
	rec     domain.Recorder     // nil: nothing is counted
	energy  domain.EnergyMeter  // nil: no energy is recorded
	peers   domain.WorkerPeers  // nil: no worker
	cluster domain.ClusterPeers // nil: not a cluster head
	// steps: the step runner (nil: the real one); ws and fetcher: the build workspaces and
	// the fetch (see build_test.go)
	steps   domain.StepRunner
	ws      domain.BuildWorkspaces
	fetcher domain.SourceFetcher
	sink    domain.OutputUploader
	// events: the sink of job events (nil: none are sent)
	events domain.JobEventSink
	// inv: the host inventory (nil: none)
	inv rootdomain.InventoryProvider
	// hw: the node's hardware claim ledger (nil: none)
	hw *rootdomain.HardwareClaimLedger
	// rdev: the remote device bridge (nil: none)
	rdev rootdomain.RemoteDeviceManager
	// attemptPrep prepares job attempts for remote devices (nil: none)
	attemptPrep rootdomain.RemoteDeviceAttemptPreparer
}

// logBuffer is the runner log a test reads while the runner still writes it, so reads and
// writes share one lock.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), port: testkit.FreePort(t), note: &recorder{}, logs: &logBuffer{}}
	e.fake = filepath.Join(e.dir, "machine")
	e.marker = filepath.Join(e.dir, "order.txt")
	baseline, sha := testkit.Baseline(t)
	e.baseSHA = sha
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(e.fake, 0o700))
	e.write("gufo.container", baseline)
	e.write("port", fmt.Sprint(e.port))
	e.write("images", "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0\n")
	cmd, _ := json.Marshal([]string{"python3", "-I", testkit.MockServer(), "--port", "{port}", "--slots", "{slots}", "--n-ctx", "{n_ctx}", "--gufo"})
	e.write("mock_cmd.json", string(cmd))

	store, err := sqlite.Open(filepath.Join(e.dir, "nexus.db"))
	must(err)
	e.store = store
	fake, err := machine.NewFake(e.fake)
	must(err)
	e.mach = fake
	t.Cleanup(func() {
		_ = e.mach.Close() // always stop the mock server
		_ = e.store.Close()
	})
	e.cfg = service.Config{
		Policy: testkit.Policy(e.port), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: filepath.Join(e.dir, "results"), HealthTimeout: 20 * time.Second, HealthPoll: 50 * time.Millisecond,
		GuardPoll: 100 * time.Millisecond, IdlePoll: 50 * time.Millisecond, GuardMaxReadFailures: 3, MaxResumes: 2,
	}
	e.build()
	return e
}

// build makes a new service and runner over the same store, as a daemon restart would.
func (e *env) build() {
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: e.logs}, nil))
	var steps domain.StepRunner = steprun.Runner{}
	if e.steps != nil {
		steps = e.steps
	}
	e.svc, e.runner = service.New(e.cfg, service.Deps{Store: e.store, Machine: e.mach, GPU: e.gpu, Server: gufo.New(e.cfg.Policy.ServerBaseURL, "/health"),
		Notifier: e.note, Steps: steps, Spans: results.Reader{}, Log: log, Recorder: e.rec, Energy: e.energy, Probe: netprobe.New(), Peers: e.peers,
		Workspaces: e.ws, Fetcher: e.fetcher, OutputSink: e.sink, Cluster: e.cluster, AuthPolicy: authz.Provider(e.policy), Outputs: results.Outputs{Root: e.cfg.ResultsRoot}, Events: e.events, Inventory: e.inv, RemoteDevices: e.rdev, AttemptPreparer: e.attemptPrep, HardwareClaims: e.hw})
}

func (e *env) write(name, text string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.fake, name), []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.fake, name))
	return string(b)
}

func (e *env) restarts() []string { return strings.Fields(e.read("restarts")) }

func (e *env) unitSHA() string { return domain.SHA256Text(e.read("gufo.container")) }

func (e *env) variantSHA(server string) string {
	e.t.Helper()
	spec, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"server":`+server+`}`), e.cfg.Policy)
	if err != nil {
		e.t.Fatal(err)
	}
	baseline, _ := testkit.Baseline(e.t)
	unit, err := domain.RenderUnit(baseline, spec.Server)
	if err != nil {
		e.t.Fatal(err)
	}
	return domain.SHA256Text(unit)
}

// doc builds a job document with one step of the stand-in tool.
func (e *env) doc(id, server string, prio int, tool string, extra ...string) string {
	args, _ := json.Marshal(append([]string{"exp1", "--marker", e.marker}, extra...))
	return fmt.Sprintf(`{"id":%q,"owner":"tester","priority":%d,"server":%s,"steps":[{"tool":%q,"args":%s}]}`, id, prio, server, tool, args)
}

func (e *env) submit(doc string) *domain.Job {
	e.t.Helper()
	j, err := e.svc.Submit(context.Background(), []byte(doc))
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

func (e *env) add(id, server string, prio int, extra ...string) {
	e.t.Helper()
	e.submit(e.doc(id, server, prio, "fake", extra...))
}

func (e *env) job(id string) *domain.Job {
	e.t.Helper()
	j, err := e.store.GetJob(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

func (e *env) halted() string {
	v, _, _ := e.store.GetSetting(context.Background(), "halted")
	return v
}

// queueEmpty: nothing is pending and nothing is being worked on.
func (e *env) queueEmpty() bool {
	counts, err := e.store.CountJobs(context.Background())
	if err != nil {
		return false
	}
	return counts[domain.JobPending]+counts[domain.JobInstalling]+counts[domain.JobRunning]+counts[domain.JobCollecting]+counts[domain.JobRestoring] == 0
}

// stepRunning: some step has a live process.
func (e *env) stepRunning() bool {
	jobs, _, _ := e.store.ListJobs(context.Background(), domain.JobFilter{States: []domain.JobState{domain.JobRunning}})
	for _, j := range jobs {
		for _, s := range j.Run.Steps {
			if s.PID != 0 {
				return true
			}
		}
	}
	return false
}

// run starts the runner, calls hook once as soon as a step is running, waits until `until`
// holds, then stops the runner (which stops the step and restores the baseline) and waits.
//
// Nothing here may wait without a limit: a hook that does not return, or a runner that does not
// stop after its context ends, fails the test with every goroutine's stack and the runner log
// instead of holding the whole package until the test binary's own timeout.
func (e *env) run(until func() bool, hook func()) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	fail := func(why string) {
		cancel()
		select {
		case <-done:
		case <-time.After(runStopLimit):
			why += "; the runner did not stop within " + runStopLimit.String() + " of its context ending either"
		}
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		e.t.Fatalf("%s\nrunner log:\n%s\ngoroutines:\n%s", why, e.logs.String(), buf)
	}
	deadline := time.Now().Add(40 * time.Second)
	for !until() {
		if hook != nil && e.stepRunning() {
			hookDone := make(chan struct{})
			go func(h func()) { defer close(hookDone); h() }(hook)
			hook = nil
			select {
			case <-hookDone:
			case <-time.After(runHookLimit):
				fail("the hook of run did not return within " + runHookLimit.String())
			}
		}
		if time.Now().After(deadline) {
			fail("timed out waiting")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(runStopLimit):
		fail("the runner did not stop within " + runStopLimit.String() + " of its context ending")
	}
}

// The limits that keep a stuck run from hanging the package: far above what a healthy one takes.
const (
	runHookLimit = 30 * time.Second
	runStopLimit = 60 * time.Second
)

func (e *env) runAll() { e.t.Helper(); e.run(e.queueEmpty, nil) }

// assertBaseline: the unit is the baseline, the runner knows it, and the server has the
// baseline's slots.
func (e *env) assertBaseline() {
	e.t.Helper()
	if e.unitSHA() != e.baseSHA {
		e.t.Error("the installed unit is not the baseline")
	}
	q, err := e.svc.Queue(context.Background())
	if err != nil || q.Installed != "baseline" {
		e.t.Errorf("queue says installed=%v (%v)", q, err)
	}
	resp, err := http.Get(e.cfg.Policy.ServerBaseURL + "/props")
	if err != nil {
		e.t.Fatalf("the baseline server is not answering: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var p struct {
		TotalSlots int `json:"total_slots"`
	}
	if json.NewDecoder(resp.Body).Decode(&p) != nil || p.TotalSlots != 4 {
		e.t.Errorf("baseline server has %d slots", p.TotalSlots)
	}
}

func outcomes(j *domain.Job) string {
	var out []string
	for _, s := range j.Run.Steps {
		out = append(out, s.Outcome)
	}
	return strings.Join(out, " ")
}

func eq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// ------------------------------------------------------------------------------------------

func TestPriorityOrderAndTiesBySubmitTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, j := range []struct {
		id   string
		prio int
	}{{"low", 1}, {"high-first", 5}, {"high-second", 5}, {"mid", 3}} {
		e.add(j.id, base, j.prio)
		time.Sleep(2 * time.Millisecond)
	}
	e.runAll()
	b, _ := os.ReadFile(e.marker)
	eq(t, "run order", strings.Join(strings.Fields(string(b)), " "), "high-first high-second mid low")
	eq(t, "restarts", strings.Join(e.restarts(), " "), e.baseSHA) // the stopped baseline server is started once, then left alone
	st := e.job("low")
	eq(t, "state", st.State, domain.JobDone)
	if st.Run.Props == nil || st.Run.Props.TotalSlots != 4 || *st.Run.Steps[0].Exit != 0 {
		t.Errorf("run record: %+v", st.Run)
	}
	if fi, err := os.Stat(filepath.Join(st.Run.Steps[0].Out, "spans")); err != nil || !fi.IsDir() {
		t.Error("the step's result directory was not used")
	}
	e.assertBaseline()
}

func TestSameConfigurationSkipsTheRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("a1", ram16, 9)
	e.add("a2", ram16, 8)
	e.add("b1", ram8, 7)
	e.add("base", base, 6)
	e.runAll()
	a, b := e.variantSHA(ram16), e.variantSHA(ram8)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{a, b, e.baseSHA}, " "))
	for id, want := range map[string]bool{"a1": true, "a2": false, "b1": true, "base": true} {
		eq(t, id+" restarted", e.job(id).Run.Restarted, want)
	}
	a2 := e.job("a2")
	eq(t, "a2 state", a2.State, domain.JobDone)
	if !strings.Contains(a2.Run.Configured, "capacity_bytes=17179869184") {
		t.Errorf("a2 configured = %q", a2.Run.Configured)
	}
	inv, _ := os.ReadFile(filepath.Join(a2.Run.Steps[0].Out, "invocations"))
	if !strings.Contains(string(inv), "--cache-ram-bytes 17179869184") {
		t.Errorf("the tool was not told the server flags: %s", inv)
	}
	e.assertBaseline()
}

// Among equal priorities a job whose configuration is installed goes first; a higher
// priority always wins over a matching configuration.
func TestInstalledConfigurationBreaksPriorityTiesOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("a1", ram16, 9)
	e.add("b-equal", ram8, 5) // submitted before a2, but a2 matches what a1 installs
	time.Sleep(2 * time.Millisecond)
	e.add("a2", ram16, 5)
	e.add("b-higher", ram8, 7) // must still run before a2: priority first
	e.add("a3", ram16, 5)
	e.runAll()
	b, _ := os.ReadFile(e.marker)
	// a1 installs A; b-higher (7) beats the matching a2/a3 (5) and installs B; then among the
	// 5s the matching b-equal goes first; then a2, a3.
	eq(t, "run order", strings.Join(strings.Fields(string(b)), " "), "a1 b-higher b-equal a2 a3")
	a, bb := e.variantSHA(ram16), e.variantSHA(ram8)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{a, bb, a, e.baseSHA}, " "))
}

func TestResultsAreNumbersAndIDsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.write("journal.log", "")
	// the step sleeps a little so the hook's log lines land inside the job's window
	doc := strings.Replace(e.doc("n1", ram16, 0, "fake", "--spans", "3", "--sleep", "0.3"), `"owner"`, `"notes":"PRIVATE notes are never posted","owner"`, 1)
	e.submit(doc)
	e.run(e.queueEmpty, func() {
		f := e.mach.(*machine.Fake)
		f.LogLine("gufo event=capture_refused session=3 reason=byte_capacity PRIVATE text")
		f.LogLine("gufo event=capture_refused session=1 reason=byte_capacity")
		f.LogLine("gufo event=snapshot_evicted reason=lru")
	})
	j := e.job("n1")
	eq(t, "state", j.State, domain.JobDone)
	if j.Run.Journal == nil || j.Run.Journal.Counts["capture_refused:byte_capacity"] != 2 || j.Run.Journal.Counts["snapshot_evicted:lru"] != 1 || j.Run.Journal.ByteCapacity != 2 {
		t.Errorf("journal counts: %+v", j.Run.Journal)
	}
	titles := e.note.titles()
	eq(t, "first post", titles[0], "nexus job started n1")
	eq(t, "last post", titles[len(titles)-1], "nexus job done n1")
	spanPosts := 0
	for _, n := range e.note.all() {
		if n.Title == "" || n.Topic != "test-topic" {
			t.Errorf("post without a title or on the wrong topic: %+v", n)
		}
		if strings.HasPrefix(n.Title, "nexus span n1/01-fake-exp1") {
			spanPosts++
			eq(t, "span ttft_s", n.Body["ttft_s"], any(1.235))
			eq(t, "span case", n.Body["case"], any("w1"))
			eq(t, "span part", n.Body["part"], any("1/1"))
			if !strings.HasPrefix(n.Body["span"].(string), "exp1-case-with-a-long-name-rep1-s0") {
				t.Errorf("span name %v", n.Body["span"])
			}
		}
	}
	eq(t, "span posts", spanPosts, 3)
	last := e.note.all()[len(e.note.all())-1]
	eq(t, "results path", last.Body["results"], any(j.Run.Results))
	eq(t, "priority of a done post", last.Priority, 3)

	detail, err := e.svc.Get(context.Background(), "n1")
	if err != nil || len(detail.Spans) != 3 {
		t.Fatalf("stored spans: %d %v", len(detail.Spans), err)
	}
	posts, _ := json.Marshal(e.note.all())
	spans, _ := json.Marshal(detail.Spans)
	for what, blob := range map[string]string{"posts": string(posts), "stored spans": string(spans), "runner log": e.logs.String()} {
		if strings.Contains(blob, "PRIVATE") || strings.Contains(blob, "summary_text") {
			t.Errorf("free text leaked into the %s", what)
		}
	}
	if b, _ := os.ReadFile(j.Run.Steps[0].Log); !strings.Contains(string(b), "PRIVATE tool output") {
		t.Error("the tool's own output should be in the step log, and only there")
	}
	eq(t, "spans counted", j.Run.Steps[0].Spans, 3)
}

func TestSpansOffPostsStartAndFinishOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.submit(strings.Replace(e.doc("q1", base, 0, "fake"), `"owner"`, `"notify":{"spans":false,"topic":"other-topic"},"owner"`, 1))
	e.runAll()
	eq(t, "posts", strings.Join(e.note.titles(), " | "), "nexus job started q1 | nexus job done q1")
	eq(t, "topic", e.note.all()[0].Topic, "other-topic")
	if d, _ := e.svc.Get(context.Background(), "q1"); len(d.Spans) != 2 {
		t.Error("spans are still stored when they are not posted")
	}
}

func TestStepFailureIsRecordedAndLaterStepsStillRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	doc := strings.Replace(e.doc("f1", ram16, 0, "fake", "--exit", "3"), `}]}`, `},{"tool":"fake","args":["exp3"]}]}`, 1)
	e.submit(doc)
	e.runAll()
	j := e.job("f1")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeStepFailed)
	eq(t, "outcomes", outcomes(j), "failed ok")
	eq(t, "exit", *j.Run.Steps[0].Exit, 3)
	// the log line says the status, not the address of the pointer that holds it
	if log := e.logs.String(); !strings.Contains(log, "exit=3") || strings.Contains(log, "exit=0x") {
		t.Errorf("the step's exit in the log:\n%s", log)
	}
	all := e.note.all()
	eq(t, "priority of a failed post", all[len(all)-1].Priority, 4)
	e.assertBaseline()
}

func TestGuardTripStopsTheStepAndRestores(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	doc := strings.Replace(e.doc("g1", ram16, 0, "fake", "--spans", "50", "--sleep", "1"), `}]}`, `},{"tool":"fake","args":["exp3"]}]}`, 1)
	e.submit(doc)
	e.run(e.queueEmpty, func() { e.write("mem_available_gib", "2.5") })
	j := e.job("g1")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, "guard")
	eq(t, "outcomes", outcomes(j), "guard skipped")
	if j.Run.Steps[0].Exit != nil || j.Run.Steps[0].MinMemSeenGiB == nil || *j.Run.Steps[0].MinMemSeenGiB != 2.5 || j.Run.Steps[0].PID != 0 {
		t.Errorf("step record: %+v", j.Run.Steps[0])
	}
	r := e.restarts()
	eq(t, "last restart", r[len(r)-1], e.baseSHA)
	found := false
	for _, n := range e.note.all() {
		found = found || (n.Title == "nexus job failed g1" && n.Priority == 4)
	}
	if !found {
		t.Errorf("no priority 4 post for the failure: %v", e.note.titles())
	}
	e.assertBaseline()
}

func TestStepTimeout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spec, err := domain.ParseJob([]byte(e.doc("t1", base, 0, "fake", "--spans", "50", "--sleep", "1")), e.cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	spec.Steps[0].TimeoutMin = 0.01 // 0.6 s: below what a job document may ask for
	if err := e.store.CreateJob(context.Background(), &domain.Job{ID: "t1", Owner: "tester", ServerKey: spec.Server.Key(), Spec: *spec}); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	j := e.job("t1")
	eq(t, "error", j.Error, "timeout")
	eq(t, "outcomes", outcomes(j), "timeout")
}

func TestFailedStartFailsTheJobRestoresAndCarriesOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.write("fail_start", "--cache-ram-bytes 8589934592")
	e.add("bad", ram8, 5)
	e.add("good", ram16, 1)
	e.runAll()
	bad := e.job("bad")
	eq(t, "bad state", bad.State, domain.JobFailed)
	eq(t, "bad error", bad.Error, domain.CodeServiceFailed)
	eq(t, "good state", e.job("good").State, domain.JobDone)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{e.variantSHA(ram8), e.baseSHA, e.variantSHA(ram16), e.baseSHA}, " "))
	e.assertBaseline()
}

func TestMissingImageChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("noimg", `{"image_tag":"9.9.9"}`, 9)
	e.runAll()
	eq(t, "error", e.job("noimg").Error, domain.CodeImageMissing)
	eq(t, "restarts", len(e.restarts()), 0)
	eq(t, "unit", e.unitSHA(), e.baseSHA)
}

func TestHealthTimeoutThenRestoreTimeoutHalts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.HealthTimeout = time.Second
	e.build()
	cmd, _ := json.Marshal([]string{"python3", "-I", "-c", "import time; time.sleep(30)"}) // a server that never answers
	e.write("mock_cmd.json", string(cmd))
	e.add("slow", ram16, 5)
	e.run(func() bool { return e.halted() != "" }, nil)
	eq(t, "job error", e.job("slow").Error, domain.CodeHealthTimeout)
	eq(t, "job state", e.job("slow").State, domain.JobFailed)
	eq(t, "halt code", e.halted(), domain.CodeRestoreHealth)
	eq(t, "unit", e.unitSHA(), e.baseSHA)
}

func TestCancelPendingAndRunning(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("c1", ram16, 5, "--spans", "50", "--sleep", "1")
	e.add("c2", ram16, 1)
	if j, err := e.svc.Cancel(ctx, "c2"); err != nil || j.State != domain.JobCancelled {
		t.Fatalf("cancel pending: %v", err)
	}
	e.run(e.queueEmpty, func() {
		if j, err := e.svc.Cancel(ctx, "c1"); err != nil || !j.CancelRequested {
			t.Errorf("cancel running: %v", err)
		}
	})
	c1 := e.job("c1")
	eq(t, "c1 state", c1.State, domain.JobCancelled)
	eq(t, "c1 outcomes", outcomes(c1), "cancelled")
	eq(t, "c1 pid", c1.Run.Steps[0].PID, 0)
	if _, err := e.svc.Cancel(ctx, "c1"); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Errorf("cancel of a finished job: %v", err)
	}
	if _, err := e.svc.Cancel(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("cancel of an unknown job: %v", err)
	}
	if c2 := e.job("c2"); c2.StartedAt != nil || len(c2.Run.Steps) != 0 {
		t.Error("the cancelled pending job was started")
	}
	e.assertBaseline()
}

func TestPauseFinishesTheCurrentJobThenWaits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("p1", ram16, 5, "--spans", "2", "--sleep", "0.4")
	e.add("p2", ram16, 1)
	idle := func() bool {
		q, err := e.svc.Queue(ctx)
		return err == nil && e.job("p1").State == domain.JobDone && q.Installed == "baseline"
	}
	e.run(idle, func() { _ = e.svc.Pause(ctx) })
	eq(t, "p1", e.job("p1").State, domain.JobDone)
	eq(t, "p2", e.job("p2").State, domain.JobPending)
	e.assertBaseline()
	n := len(e.restarts())
	end := time.Now().Add(600 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil) // still paused: nothing happens
	eq(t, "p2 while paused", e.job("p2").State, domain.JobPending)
	eq(t, "restarts while paused", len(e.restarts()), n)
	if q, _ := e.svc.Queue(ctx); !q.Paused || q.Counts["pending"] != 1 || q.Counts["done"] != 1 {
		t.Errorf("queue state: %+v", q)
	}
	_ = e.svc.Resume(ctx)
	e.runAll()
	eq(t, "p2 after resume", e.job("p2").State, domain.JobDone)
}

func TestReprioritizeOnlyWhilePending(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("first", base, 0, "--spans", "3", "--sleep", "0.3")
	e.add("second", base, 0)
	e.add("third", base, 0)
	if j, err := e.svc.Reprioritize(ctx, "third", 50); err != nil || j.Priority != 50 {
		t.Fatalf("reprioritize pending: %v", err)
	}
	for _, bad := range []int{101, -101} {
		if _, err := e.svc.Reprioritize(ctx, "second", bad); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("priority %d: %v", bad, err)
		}
	}
	if _, err := e.svc.Reprioritize(ctx, "nobody", 1); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown job: %v", err)
	}
	e.run(e.queueEmpty, func() {
		// "third" is running now: its priority can no longer change, and raising "first"
		// above it does not pre-empt it
		if _, err := e.svc.Reprioritize(ctx, "third", 1); !errors.Is(err, domain.ErrNotPending) {
			t.Errorf("reprioritize running: %v", err)
		}
		if _, err := e.svc.Reprioritize(ctx, "second", 100); err != nil {
			t.Errorf("reprioritize pending while another job runs: %v", err)
		}
	})
	b, _ := os.ReadFile(e.marker)
	eq(t, "run order", strings.Join(strings.Fields(string(b)), " "), "third second first")
	if _, err := e.svc.Reprioritize(ctx, "first", 1); !errors.Is(err, domain.ErrNotPending) {
		t.Errorf("reprioritize finished: %v", err)
	}
	eq(t, "priority of a finished job", e.job("third").Priority, 50)
}

func TestRestoreWithAChangedBackupHaltsUrgently(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	baseline, _ := testkit.Baseline(t)
	e.add("h1", ram16, 0, "--sleep", "0.3")
	e.run(func() bool { return e.halted() != "" }, func() { e.write("backup", baseline+"# changed\n") })
	eq(t, "unit", e.unitSHA(), e.variantSHA(ram16)) // an unverified backup is never copied over the unit
	eq(t, "halt code", e.halted(), domain.CodeBackupMismatch)
	eq(t, "job", e.job("h1").State, domain.JobDone)
	last := e.note.all()[len(e.note.all())-1]
	eq(t, "urgent title", last.Title, "nexus HALTED backup_sha_mismatch")
	eq(t, "urgent priority", last.Priority, 5)

	e.build() // a daemon restart does not clear the halt
	e.add("h2", base, 0)
	end := time.Now().Add(400 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	eq(t, "h2 while halted", e.job("h2").State, domain.JobPending)
	if q, _ := e.svc.Queue(ctx); q.Halted != domain.CodeBackupMismatch || q.Installed != "variant" {
		t.Errorf("queue state: %+v", q)
	}

	e.write("backup", baseline)
	_, _ = e.svc.Unhalt(ctx)
	e.runAll()
	eq(t, "h2 after unhalt", e.job("h2").State, domain.JobDone)
	e.assertBaseline()
}

func TestRestoreWithWrongPropsHalts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("w1", ram16, 0, "--sleep", "0.3")
	e.run(func() bool { return e.halted() != "" }, func() {
		// from now on the "machine" comes up with 2 slots whatever the unit says
		e.write("mock_cmd.json", strings.Replace(e.read("mock_cmd.json"), "{slots}", "2", 1))
	})
	eq(t, "halt code", e.halted(), domain.CodeRestoreProps)
	eq(t, "job", e.job("w1").State, domain.JobDone)
	eq(t, "unit", e.unitSHA(), e.baseSHA)
	all := e.note.all()
	eq(t, "urgent priority", all[len(all)-1].Priority, 5)
}

func TestUnitChangedBySomeoneElseIsLeftAlone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	baseline, _ := testkit.Baseline(t)
	foreign := strings.Replace(baseline, "--sessions 4", "--sessions 2", 1)
	e.write("gufo.container", foreign)
	e.add("x1", ram16, 0)
	e.run(func() bool { return e.halted() != "" }, nil)
	eq(t, "unit untouched", e.read("gufo.container"), foreign)
	eq(t, "halt code", e.halted(), domain.CodeForeignUnit)
	x1 := e.job("x1")
	eq(t, "job back in the queue", x1.State, domain.JobPending)
	if x1.StartedAt != nil || len(x1.Run.Steps) != 0 {
		t.Errorf("the requeued job kept run state: %+v", x1.Run)
	}
	eq(t, "restarts", len(e.restarts()), 0)
	if _, err := os.Stat(filepath.Join(e.fake, "backup")); err == nil {
		t.Error("a foreign unit was backed up as the baseline")
	}
}

func TestUnitChangedDuringAJobIsLeftAlone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	baseline, _ := testkit.Baseline(t)
	foreign := strings.Replace(baseline, "--sessions 4", "--sessions 2", 1)
	e.add("y1", ram16, 0, "--sleep", "0.3")
	e.run(func() bool { return e.halted() != "" }, func() { e.write("gufo.container", foreign) })
	eq(t, "unit untouched", e.read("gufo.container"), foreign)
	eq(t, "halt code", e.halted(), domain.CodeForeignUnit)
}

func TestStopRestoresAndTheNextStartResumes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("s1", ram16, 0, "--spans", "4", "--sleep", "0.5")
	firstSpan := func() bool {
		d, err := e.svc.Get(context.Background(), "s1")
		return err == nil && len(d.Spans) >= 1
	}
	e.run(firstSpan, nil) // the runner is stopped mid-step
	s1 := e.job("s1")
	eq(t, "state after the stop", s1.State, domain.JobRunning)
	eq(t, "outcome after the stop", outcomes(s1), domain.OutcomeInterrupted)
	e.assertBaseline()
	spanDir := filepath.Join(s1.Run.Steps[0].Out, "spans")
	before := map[string]time.Time{}
	entries, _ := os.ReadDir(spanDir)
	for _, en := range entries {
		fi, _ := en.Info()
		before[en.Name()] = fi.ModTime()
	}
	posted := len(e.note.all())

	e.build() // the next daemon start
	e.runAll()
	s1 = e.job("s1")
	eq(t, "state", s1.State, domain.JobDone)
	eq(t, "resumes", s1.Run.Resumes, 1)
	eq(t, "exit", *s1.Run.Steps[0].Exit, 0)
	entries, _ = os.ReadDir(spanDir)
	eq(t, "span files", len(entries), 4)
	for name, mod := range before {
		if fi, err := os.Stat(filepath.Join(spanDir, name)); err != nil || !fi.ModTime().Equal(mod) {
			t.Errorf("finished span %s was redone", name)
		}
	}
	spanPosts := 0
	for _, title := range e.note.titles() {
		if strings.HasPrefix(title, "nexus span") {
			spanPosts++
		}
	}
	eq(t, "span posts across the stop", spanPosts, 4) // each span is posted once
	if posted == 0 {
		t.Error("nothing was posted before the stop")
	}
	e.assertBaseline()
}

func TestStoppedJobWithAToolThatCannotResumeFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.submit(e.doc("k1", ram16, 0, "plain", "--spans", "4", "--sleep", "0.5"))
	e.run(e.stepRunning, nil)
	e.build()
	e.runAll()
	k1 := e.job("k1")
	eq(t, "state", k1.State, domain.JobFailed)
	eq(t, "error", k1.Error, domain.CodeNotResumable)
	all := e.note.all()
	eq(t, "priority", all[len(all)-1].Priority, 4)
	e.assertBaseline()
}

func TestRenderNeedsTheBaselineAndChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	res, err := e.svc.Render(ctx, []byte(e.doc("r1", ram16, 0, "fake")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "variant sha", res.SHA256, e.variantSHA(ram16))
	if !strings.Contains(res.Diff, "--cache-ram-bytes 17179869184") || strings.Count(res.Diff, "\n") != 4 {
		t.Errorf("diff:\n%s", res.Diff)
	}
	eq(t, "unit untouched", e.unitSHA(), e.baseSHA)
	eq(t, "restarts", len(e.restarts()), 0)
	if _, err := e.svc.Render(ctx, []byte(`{"owner":"o","steps":[{"tool":"bash","args":[]}]}`)); !errors.Is(err, domain.ErrInvalidJob) {
		t.Errorf("render of a hostile job: %v", err)
	}
	if _, err := e.svc.Submit(ctx, []byte(e.doc("r1", ram16, 0, "fake"))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, []byte(e.doc("r1", ram16, 0, "fake"))); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Errorf("duplicate id: %v", err)
	}
}
