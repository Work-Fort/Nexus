package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const (
	engUnit = "nexus-llama-server.service"
	eng1    = `{"engine":"llama-server","image_tag":"t1","flags":{"--ctx-size":"4096","--model":"fam/m-Q4.gguf"}}`
	engRef  = "localhost/llamacpp-test:t1"
)

// engineEnv is the scratch queue with the engine's image on the machine.
func engineEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.write("images", e.read("images")+engRef+"\n")
	return e
}

// engineTimeout sets how long the engine's health is waited for.
func (e *env) engineTimeout(d time.Duration) {
	e.cfg.Policy.Engines[domain.EngineLlamaServer].HealthTimeout = d
	e.build()
}

// engineLog is the fake machine's log of engine starts and stops: the words "start" and "stop".
func (e *env) engineLog() []string {
	var out []string
	for _, l := range strings.Split(e.read("engine.log"), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

func (e *env) engineCount(verb string) int { return count(e.engineLog(), verb) }

func (e *env) engineActive() bool { return e.read("engine.active") != "" }

// machineState is the runner's persisted machine state.
func (e *env) machineState() domain.MachineState {
	e.t.Helper()
	var ms domain.MachineState
	raw, _, err := e.store.GetSetting(context.Background(), "machine")
	if err != nil {
		e.t.Fatal(err)
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &ms); err != nil {
			e.t.Fatal(err)
		}
	}
	return ms
}

// engineGone: the engine is stopped and never ran beside the baseline server, and the
// runner has forgotten it.
func (e *env) engineGone() {
	e.t.Helper()
	if e.engineActive() {
		e.t.Error("the engine still runs")
	}
	if c := e.read("conflicts"); c != "" {
		e.t.Errorf("two servers ran for the port:\n%s", c)
	}
	if ms := e.machineState(); ms.EngineUnit != "" || ms.EngineJob != "" {
		e.t.Errorf("the runner still knows an engine: %+v", ms)
	}
}

func (e *env) health() int {
	resp, err := http.Get(e.cfg.Policy.ServerBaseURL + "/health")
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (e *env) fileExists(path string) bool { _, err := os.Stat(path); return err == nil }

// A job on the engine: the baseline server is stopped, the engine starts and answers, the
// steps run on it, then the engine is stopped and the baseline server is back.
func TestEngineJobFullLifecycle(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("llama", eng1, 5, "--spans", "3", "--sleep", "0.2")
	var seen struct {
		engine, stopped bool
		health          int
		stateFile       string
	}
	e.run(e.queueEmpty, func() {
		seen.engine, seen.health, seen.stateFile = e.engineActive(), e.health(), strings.TrimSpace(e.read("state"))
		seen.stopped = e.read("stops") != ""
	})
	j := e.job("llama")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
	if !seen.engine || seen.health != 200 || !seen.stopped || seen.stateFile != "inactive" {
		t.Errorf("while the step ran: engine active %v, health %d, baseline server stopped %v (state %q)", seen.engine, seen.health, seen.stopped, seen.stateFile)
	}
	run := j.Run
	eq(t, "engine", run.Engine, "llama-server")
	eq(t, "engine image", run.EngineImage, engRef)
	eq(t, "image id", run.ImageID, domain.SHA256Text(engRef))
	eq(t, "server stopped", run.ServerStopped, true)
	eq(t, "restarted", run.Restarted, true)
	for _, want := range []string{"llama-server --host 0.0.0.0 --port 8080 --no-webui", "--ctx-size 4096", "--model /models/fam/m-Q4.gguf"} {
		if !strings.Contains(run.ServerFlags, want) {
			t.Errorf("server flags %q lack %q", run.ServerFlags, want)
		}
	}
	if !reflect.DeepEqual(run.ServedModels, []string{"example-model"}) || run.ServedModelsNote != "" {
		t.Errorf("served models %v (%q)", run.ServedModels, run.ServedModelsNote)
	}
	// the job keeps the path relative to the models root; only the command has the container path
	if sv := j.Spec.Server; sv.Flags["--model"].Value != "fam/m-Q4.gguf" {
		t.Errorf("the job's model path: %+v", sv.Flags["--model"])
	}
	if strings.Contains(run.ServerFlags, "/path/to") || strings.Contains(run.ServerFlags, "podman") {
		t.Errorf("server flags show more than the flags: %q", run.ServerFlags)
	}
	if run.Props == nil || run.Props.TotalSlots == 0 {
		t.Errorf("props: %+v", run.Props)
	}
	// the command line the machine was given
	var argv []string
	for _, l := range strings.Split(e.read("engine.log"), "\n") {
		if strings.HasPrefix(l, "start ") {
			_ = json.Unmarshal([]byte(strings.TrimPrefix(l, "start "+engUnit+" ")), &argv)
		}
	}
	want, _ := domain.BuildEngineArgv(testkit.Engine(), j.Spec.Server, j.ID)
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Errorf("engine command line:\n got %q\nwant %q", argv, want)
	}
	eq(t, "starts", e.engineCount("start"), 1)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
	for _, title := range []string{"nexus job started llama", "nexus job done llama"} {
		if count(e.note.titles(), title) != 1 {
			t.Errorf("notifications %v lack %q", e.note.titles(), title)
		}
	}
}

// The engine is refused where it is not configured, and nothing is touched for an image
// that is not on the machine.
func TestEngineJobRefusedWithoutConfigOrImage(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.cfg.Policy.Engines = nil
	e.build()
	if _, err := e.svc.Submit(context.Background(), []byte(e.doc("no", eng1, 0, "fake"))); err == nil || !strings.Contains(err.Error(), "engine llama-server is not configured") {
		t.Errorf("submit without the engine configured: %v", err)
	}
	e = newEnv(t) // the image is not on the machine
	e.add("noimg", eng1, 0)
	e.runAll()
	j := e.job("noimg")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeImageAbsent)
	eq(t, "starts", e.engineCount("start"), 0)
	eq(t, "stops of the baseline server", e.read("stops"), "") // the baseline server was never touched
}

// A step that fails (and one that exits non-zero while another follows): the job fails, the
// engine is stopped, the baseline server is restored, and the next job does not find the
// engine running.
func TestEngineStoppedAndGufoRestoredWhenAStepFails(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("bad", eng1, 5, "--spans", "1", "--exit", "3")
	e.runAll()
	j := e.job("bad")
	eq(t, "state", j.State, domain.JobFailed)
	if j.Run.Engine != "llama-server" {
		t.Errorf("run record engine = %q", j.Run.Engine)
	}
	eq(t, "starts", e.engineCount("start"), 1)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
	if e.health() != 200 {
		t.Errorf("the baseline server does not answer: %d", e.health())
	}
	// the next engine job starts its engine afresh after the failure
	e.add("good", eng1, 0, "--spans", "1")
	e.runAll()
	eq(t, "state", e.job("good").State, domain.JobDone)
	eq(t, "starts", e.engineCount("start"), 2)
	e.engineGone()
	e.assertBaseline()
}

// An engine that never answers: the job fails with engine_health_timeout, the engine is
// stopped, the baseline server comes back, no step ran.
func TestEngineHealthTimeout(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine_hang", "")
	e.engineTimeout(600 * time.Millisecond)
	e.add("slow", eng1, 5)
	e.runAll()
	j := e.job("slow")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeEngineHealthTimeout)
	if e.fileExists(e.marker) {
		t.Error("a step ran on an engine that never answered")
	}
	eq(t, "starts", e.engineCount("start"), 1)
	e.engineGone()
	e.assertBaseline()
}

// An engine whose unit exits during start-up: engine_exited, at once, not after the timeout.
func TestEngineExitsDuringStartup(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine_exit", "")
	e.add("dies", eng1, 5)
	began := time.Now()
	e.runAll()
	j := e.job("dies")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeEngineExited)
	if time.Since(began) > 4*time.Second {
		t.Errorf("took %v: the exit should be seen at once, not at the health timeout", time.Since(began))
	}
	e.engineGone()
	e.assertBaseline()
}

// A job cancelled while it waits for its engine: cancelled (not failed), no step ran, the
// engine is stopped and the baseline server is back.
func TestEngineCancelDuringTheHealthWait(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine_hang", "")
	e.engineTimeout(30 * time.Second)
	e.add("c1", eng1, 5)
	stop := e.startRunner()
	defer stop()
	e.await("the engine to be started", e.engineActive, stop)
	if _, err := e.svc.Cancel(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
	e.waitState("c1", domain.JobCancelled)
	stop()
	eq(t, "error", e.job("c1").Error, domain.CodeCancelled)
	if e.fileExists(e.marker) {
		t.Error("a step ran")
	}
	e.engineGone()
	e.assertBaseline()
}

// A pause with hold keeps the engine and the lane, also across a daemon restart; resume
// goes on with the same engine (no second start).
func TestEnginePauseHoldKeepsTheEngine(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	ctx := context.Background()
	e.add("h1", eng1, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.add("other", base, 1)
	e.run(e.is("h1", domain.JobPaused), func() {
		e.stepWith("h1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "h1", "", domain.ServerHold); err != nil {
			t.Errorf("pause: %v", err)
		}
	})
	if !e.engineActive() || e.engineCount("stop") != 0 {
		t.Fatalf("the engine of a held job was stopped: active %v, log %v", e.engineActive(), e.engineLog())
	}
	e.build() // a daemon restart while the job is paused
	end := time.Now().Add(700 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	eq(t, "state after a restart", e.job("h1").State, domain.JobPaused)
	eq(t, "the other job while held", e.job("other").State, domain.JobPending)
	if !e.engineActive() || e.engineCount("stop") != 0 {
		t.Fatalf("the restarted daemon stopped the engine of a held job: %v", e.engineLog())
	}
	if _, err := e.svc.ResumeJob(ctx, "h1"); err != nil {
		t.Fatal(err)
	}
	e.run(func() bool { return e.job("h1").State == domain.JobDone && e.queueEmpty() }, nil)
	eq(t, "state", e.job("h1").State, domain.JobDone)
	eq(t, "starts", e.engineCount("start"), 1)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
}

// A pause with yield stops the engine and brings the baseline server back for other jobs;
// resume starts the engine again.
func TestEnginePauseYieldStopsTheEngineAndResumeStartsItAgain(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	ctx := context.Background()
	e.add("y1", eng1, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.run(e.is("y1", domain.JobPaused), func() {
		e.stepWith("y1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "y1", "", domain.ServerYield); err != nil {
			t.Errorf("pause: %v", err)
		}
	})
	eq(t, "starts", e.engineCount("start"), 1)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
	if q, err := e.svc.Queue(ctx); err != nil || q.HeldBy != "" {
		t.Errorf("a yielded job holds the lane: %q %v", q.HeldBy, err)
	}
	if _, err := e.svc.ResumeJob(ctx, "y1"); err != nil {
		t.Fatal(err)
	}
	e.run(func() bool { return e.job("y1").State == domain.JobDone && e.queueEmpty() }, nil)
	j := e.job("y1")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "step resumes", j.Run.Steps[0].Resumes, 1)
	eq(t, "starts after the resume", e.engineCount("start"), 2)
	eq(t, "stops after the resume", e.engineCount("stop"), 2)
	e.engineGone()
	e.assertBaseline()
}

// persistEngineJob stores a main job on the engine whose one step an earlier daemon left
// running, with the machine as that daemon left it: the baseline server stopped, the engine
// active and owned by the job.
func (e *env) persistEngineJob(id string) {
	e.t.Helper()
	ctx := context.Background()
	spec, err := domain.ParseJob([]byte(e.doc(id, eng1, 5, "fake", "--spans", "1")), e.cfg.Policy)
	if err != nil {
		e.t.Fatal(err)
	}
	j := &domain.Job{ID: id, Owner: "tester", Attempt: 1, State: domain.JobPending, ServerKey: spec.Server.Key(), Spec: *spec}
	if err := e.store.CreateJob(ctx, j); err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.SetJobState(ctx, id, domain.JobRunning); err != nil {
		e.t.Fatal(err)
	}
	name := domain.StepName(0, spec.Steps[0])
	dir := filepath.Join(e.cfg.ResultsRoot, id)
	started := time.Now().UTC().Add(-time.Minute)
	j.State, j.StartedAt = domain.JobRunning, &started
	j.Run = domain.RunRecord{Results: dir, Engine: "llama-server", EngineImage: engRef, ServerStopped: true, Steps: []domain.StepResult{{Name: name, Tool: "fake", Outcome: domain.OutcomeRunning, PID: 4242,
		StatusFile: "status.json", Out: filepath.Join(dir, name), Log: filepath.Join(dir, name+".log"), StartedAt: &started}}}
	if err := e.store.UpdateJob(ctx, j); err != nil {
		e.t.Fatal(err)
	}
	ms, _ := json.Marshal(domain.MachineState{Dirty: true, DirtyRestart: true, ServerStopped: true, InstalledJob: id, InstalledKey: spec.Server.Key(),
		EngineUnit: engUnit, EngineJob: id})
	if err := e.store.SetSetting(ctx, "machine", string(ms)); err != nil {
		e.t.Fatal(err)
	}
	e.write("engine.active", engUnit)
	e.write("state", "inactive")
}

// A daemon that restarts while an engine job's step runs takes the job over with its engine
// kept, and stops the engine and restores the baseline server only when the job ends.
func TestEngineTakeoverKeepsTheEngine(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.persistEngineJob("held")
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over", func() bool { return e.job("held").Run.Steps[0].Attached == 1 }, stop)
	time.Sleep(300 * time.Millisecond) // time for anything that would stop the engine
	if !e.engineActive() || e.engineCount("stop") != 0 || e.engineCount("start") != 0 {
		t.Fatalf("the takeover touched the engine: active %v, log %v", e.engineActive(), e.engineLog())
	}
	close(proc.done)
	e.await("the job to finish", func() bool { return e.job("held").State == domain.JobDone }, stop)
	e.await("the baseline server to be back", func() bool { return e.health() == 200 && !e.engineActive() }, stop)
	stop()
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
}

// An engine unit that no job owns is stopped when the daemon starts, with a log line, and
// the baseline server comes back.
func TestOrphanEngineIsStoppedAtStartup(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine.active", engUnit)
	e.write("state", "inactive")
	e.run(func() bool { return !e.engineActive() && e.health() == 200 }, nil)
	eq(t, "stops", e.engineCount("stop"), 1)
	if !strings.Contains(e.logs.String(), "an engine unit that no job owns is running; stopping it") {
		t.Errorf("no log line for the orphan:\n%s", e.logs.String())
	}
	e.engineGone()
	e.assertBaseline()
}

// The same for an engine the machine state names for a job that has ended (a crash between
// the job's end and the stop).
func TestEngineOfAFinishedJobIsStoppedAtStartup(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.persistEngineJob("gone")
	e.job("gone") // stored as running; end it
	j := e.job("gone")
	now := time.Now().UTC()
	j.FinishedAt = &now
	if err := e.store.UpdateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetJobState(context.Background(), "gone", domain.JobDone); err != nil {
		t.Fatal(err)
	}
	e.run(func() bool { return !e.engineActive() && e.health() == 200 }, nil)
	e.engineGone()
	e.assertBaseline()
}

// startFails starts the engine and then reports a failure, as a command channel that drops
// after the unit was started does.
type startFails struct{ domain.Machine }

func (m startFails) StartEngine(ctx context.Context, run domain.EngineRun) error {
	if err := m.Machine.StartEngine(ctx, run); err != nil {
		return err
	}
	return fmt.Errorf("%w (connection lost)", domain.ErrMachine)
}

// A fatal error while an engine runs halts the runner, and the halt stops the engine and
// puts the baseline server back first.
func TestHaltStopsTheEngine(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.mach = startFails{e.mach}
	e.build()
	e.add("fatal", eng1, 5)
	e.run(func() bool { return e.halted() != "" && !e.engineActive() && e.health() == 200 }, nil)
	eq(t, "halt code", e.halted(), domain.CodeRemoteError)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	eq(t, "the unit", e.unitSHA(), e.baseSHA)
}

// A Gufo variant job right after an engine job: the engine is gone, the variant is
// installed and answers, and the two never ran together.
func TestGufoVariantAfterAnEngineJob(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("llama", eng1, 9, "--spans", "2")
	e.add("variant", ram16, 5, "--spans", "2")
	e.runAll()
	eq(t, "llama", e.job("llama").State, domain.JobDone)
	v := e.job("variant")
	eq(t, "variant", v.State, domain.JobDone)
	eq(t, "variant restarted", v.Run.Restarted, true)
	eq(t, "variant engine", v.Run.Engine, "")
	if !strings.Contains(v.Run.Configured, "capacity_bytes=17179869184") {
		t.Errorf("the variant did not run: %q", v.Run.Configured)
	}
	b, _ := os.ReadFile(e.marker)
	eq(t, "order", strings.Join(strings.Fields(string(b)), " "), "llama variant")
	eq(t, "starts", e.engineCount("start"), 1)
	e.engineGone()
	e.assertBaseline()
}

// An engine job after a Gufo variant job: the variant's unit is put back before the baseline
// server is stopped, and the engine starts fresh.
func TestEngineJobAfterAGufoVariantJob(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("variant", ram16, 9, "--spans", "2")
	e.add("llama", eng1, 5, "--spans", "2")
	e.runAll()
	eq(t, "variant", e.job("variant").State, domain.JobDone)
	eq(t, "llama", e.job("llama").State, domain.JobDone)
	eq(t, "engine starts", e.engineCount("start"), 1)
	e.engineGone()
	e.assertBaseline()
}

// Two engine jobs in a row each start their engine fresh.
func TestEngineJobsStartFresh(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("a", eng1, 9)
	e.add("b", eng1, 8)
	e.runAll()
	eq(t, "a", e.job("a").State, domain.JobDone)
	eq(t, "b", e.job("b").State, domain.JobDone)
	eq(t, "starts", e.engineCount("start"), 2)
	eq(t, "stops", e.engineCount("stop"), 2)
	e.engineGone()
	e.assertBaseline()
}

// An engine that does not stop halts the runner: the baseline server is never started
// beside it.
//
// The engine's health timeout is also how long its stop is waited for. The start keeps the
// usual timeout, so a slow start of the mock server (a real Python process) never races it;
// once the engine answers and the job runs, a reload shortens it to 700 ms, which bounds the
// wait for a stop that never comes. That wait must time out for the test to pass, so a short
// real-time bound only makes it quick, never flaky.
func TestEngineThatDoesNotStopHaltsTheRunner(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	hold := filepath.Join(t.TempDir(), "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.write("fail_engine_stop", "") // a stop does nothing (a start does not look at it)
	// the server answers well after 700 ms, as a slow Python start does: the start must not care
	e.write("engine_health_delay_ms", "1000")
	e.add("stuck", eng1, 5, "--hold", hold)
	stop := e.startRunner()
	defer stop()
	// Running: the engine was installed and answered its health path.
	e.await("the job to run on its engine", func() bool { return e.job("stuck").State == domain.JobRunning }, stop)
	next := *e.svc.Policy()
	next.Engines = map[string]*domain.EngineSettings{}
	for name, set := range e.svc.Policy().Engines {
		next.Engines[name] = set
	}
	short := *next.Engines[domain.EngineLlamaServer]
	short.HealthTimeout = 700 * time.Millisecond
	next.Engines[domain.EngineLlamaServer] = &short
	e.svc.ReloadPolicy(&next)
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	e.waitState("stuck", domain.JobDone)
	e.await("the halt", func() bool { return e.halted() == domain.CodeEngineStop }, stop)
	stop()
	if c := e.read("conflicts"); c != "" {
		t.Errorf("two servers ran for the port:\n%s", c)
	}
}

// The server journal of an engine job is read from the engine's unit; a job on the
// baseline server's from its own.
func TestEngineJournalWindowReadsTheEngineUnit(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	e.write("images", e.read("images")+engRef+"\n")
	e.add("llama", eng1, 9)
	e.add("plain", ram16, 5)
	e.runAll()
	eq(t, "llama", e.job("llama").State, domain.JobDone)
	eq(t, "plain", e.job("plain").State, domain.JobDone)
	calls := m.calls()
	if len(calls) != 2 {
		t.Fatalf("captures: %+v", calls)
	}
	eq(t, "the engine job's unit", calls[0].unit, engUnit)
	eq(t, "the other job's unit", calls[1].unit, "gufo.service")
	rec := e.job("llama").Run.ServerJournal
	if rec == nil || rec.Path == "" || !rec.LoadInWindow {
		t.Errorf("journal record: %+v", rec)
	}
}

// The queue's state says which engine runs for which job, whether it is healthy, and which
// engines the daemon is configured for; it says nothing of an engine once the job is over.
func TestQueueShowsTheEngine(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	ctx := context.Background()
	e.add("q1", eng1, 5, "--spans", "3", "--sleep", "0.3")
	var during *domain.QueueState
	e.run(e.queueEmpty, func() {
		var err error
		if during, err = queueRead(ctx, e.svc); err != nil {
			t.Error(err)
		}
	})
	if during == nil || during.Engine == nil {
		t.Fatalf("no engine in the state while the job ran: %+v", during)
	}
	eq(t, "engine", *during.Engine, domain.EngineStatus{Name: "llama-server", Job: "q1", ImageTag: "t1", Healthy: true})
	eq(t, "engines", strings.Join(during.Engines, ","), "env-engine,llama-server")
	eq(t, "server stopped", during.ServerStopped, true)
	after, err := e.svc.Queue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Engine != nil || after.ServerStopped {
		t.Errorf("after the job: engine %+v, server stopped %v", after.Engine, after.ServerStopped)
	}
	f := e.svc.Describe(ctx)
	if len(f.Engines) != 2 || f.Engines[1].Name != "llama-server" || f.Engines[1].ImageName != "localhost/llamacpp-test" || f.Engines[0].Name != "env-engine" || f.Engines[0].Params != "env" {
		t.Errorf("job format engines: %+v", f.Engines)
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "/path/to") {
		t.Error("the job format shows a path of the machine")
	}
}

// A job on an engine has no unit file: render says what runs instead, without a host path,
// and the dry-run says when the image is not on the machine.
func TestEngineRenderAndWarnings(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.cfg.Policy.Memory = &domain.MemorySettings{CapacityGiB: 128, BaselineGiB: 20}
	e.build()
	ctx := context.Background()
	r, err := e.svc.Render(ctx, []byte(e.doc("r", eng1, 0, "fake")))
	if err != nil {
		t.Fatal(err)
	}
	if r.Engine != "llama-server" || r.Image != engRef || r.Unit != "" || r.Diff != "" || r.SHA256 == "" ||
		strings.Join(r.Command, " ") != "llama-server --host 0.0.0.0 --port 8080 --no-webui --ctx-size 4096 --model /models/fam/m-Q4.gguf" {
		t.Errorf("render: %+v", r)
	}
	e.add("stored", eng1, 0)
	if r2, err := e.svc.RenderJob(ctx, "stored"); err != nil || r2.SHA256 != r.SHA256 {
		t.Errorf("render of a stored job: %+v %v", r2, err)
	}
	spec, err := e.svc.Validate(ctx, []byte(e.doc("w", eng1, 0, "fake")))
	if err != nil || len(e.svc.Warnings(ctx, spec)) != 0 {
		t.Errorf("a present image warns: %v %v", err, e.svc.Warnings(ctx, spec))
	}
	other := strings.Replace(eng1, `"t1"`, `"t9"`, 1)
	spec, err = e.svc.Validate(ctx, []byte(e.doc("w2", other, 0, "fake")))
	if w := e.svc.Warnings(ctx, spec); err != nil || len(w) != 1 || !strings.Contains(w[0], "localhost/llamacpp-test:t9 is not on the test machine") {
		t.Errorf("an absent image: %v %v", err, w)
	}
}

// Taking an engine down is server work of the job it served, recorded as a restore of that
// job; the next job's install covers only bringing up its own server. Two engine jobs back to
// back give: step, collect, restore, install, step.
func TestEngineStopBetweenJobsIsTheEarlierJobsRestore(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.add("a", eng1, 5, "--spans", "2", "--sleep", "0.1")
	e.add("b", eng1, 4, "--spans", "2", "--sleep", "0.1")
	e.runAll()
	eq(t, "a", e.job("a").State, domain.JobDone)
	eq(t, "b", e.job("b").State, domain.JobDone)
	type seg struct{ kind, job string }
	var got []seg
	for _, iv := range e.usage()["main"] {
		if (iv.JobID != "a" && iv.JobID != "b") || iv.Kind == domain.UsageDaemonDown {
			continue
		}
		if n := len(got); n > 0 && got[n-1].kind == iv.Kind && got[n-1].job == iv.JobID {
			continue
		}
		got = append(got, seg{iv.Kind, iv.JobID})
	}
	// a collect can take under a millisecond, which is not recorded: it is left out of the comparison
	var seq []seg
	for _, g := range got {
		if g.kind != "collect" {
			seq = append(seq, g)
		}
	}
	got = seq
	want := []seg{{"install", "a"}, {"step", "a"}, {"restore", "a"}, {"install", "b"}, {"step", "b"}, {"restore", "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("main lane: %v\nwant %v", got, want)
	}
	assertTiled(t, e.usage())
}

// The memory guard watches an engine that is starting: below the minimum the engine is
// stopped and the job fails with the guard's error, before it ever answers its health.
func TestEngineGuardTripsWhileInstalling(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine_hang", "")
	e.write("mem_available_gib", "2.5")
	e.engineTimeout(30 * time.Second)
	e.add("loads", eng1, 5)
	e.runAll()
	j := e.job("loads")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.OutcomeGuard)
	if !strings.Contains(j.Run.ErrorDetail, "engine start: available memory 2.5 GiB fell below the guard 6.0 GiB") {
		t.Errorf("error detail: %q", j.Run.ErrorDetail)
	}
	if j.Run.EngineMinMemSeenGiB == nil || *j.Run.EngineMinMemSeenGiB != 2.5 {
		t.Errorf("min mem seen: %v", j.Run.EngineMinMemSeenGiB)
	}
	if e.fileExists(e.marker) {
		t.Error("a step ran on an engine that tripped the guard")
	}
	e.engineGone()
	e.assertBaseline()
}

// An unreadable memory value counts as the step guard counts it: after guard_max_read_failures.
func TestEngineGuardUnreadableWhileInstalling(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.write("engine_hang", "")
	e.write("mem_available_gib", "garbage")
	e.engineTimeout(30 * time.Second)
	e.add("blind", eng1, 5)
	e.runAll()
	j := e.job("blind")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.OutcomeGuardRead)
	e.engineGone()
}

// The container of an engine is capped at the claim the job is charged: memory_gib, else the
// baseline's claim, with swap 0; with neither, uncapped and the submit warns.
func TestEngineContainerCap(t *testing.T) {
	t.Parallel()
	argvOf := func(e *env) string {
		for _, l := range strings.Split(e.read("engine.log"), "\n") {
			if strings.HasPrefix(l, "start ") {
				return l
			}
		}
		return ""
	}
	// a memory policy, no memory_gib: the baseline's claim
	e := engineEnv(t)
	e.cfg.Policy.Memory = &domain.MemorySettings{CapacityGiB: 128, BaselineGiB: 20}
	e.build()
	e.add("capped", eng1, 5)
	e.runAll()
	if a := argvOf(e); !strings.Contains(a, `"--memory","20g","--memory-swap","20g"`) {
		t.Errorf("baseline claim cap missing: %s", a)
	}
	// memory_gib wins over the baseline
	e = engineEnv(t)
	e.cfg.Policy.Memory = &domain.MemorySettings{CapacityGiB: 128, BaselineGiB: 20}
	e.build()
	e.add("explicit", `{"engine":"llama-server","image_tag":"t1","memory_gib":40,"flags":{"--model":"fam/m-Q4.gguf"}}`, 5)
	e.runAll()
	if a := argvOf(e); !strings.Contains(a, `"--memory","40g","--memory-swap","40g"`) {
		t.Errorf("memory_gib cap missing: %s", a)
	}
	// no policy, no memory_gib: uncapped
	e = engineEnv(t)
	e.cfg.Policy.Memory = nil
	e.build()
	e.add("open", eng1, 5)
	e.runAll()
	if a := argvOf(e); strings.Contains(a, "--memory") {
		t.Errorf("an uncapped engine got a limit: %s", a)
	}
}

// Without a memory policy and without memory_gib the engine runs uncapped: validate says so.
func TestEngineUncappedWarning(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	ctx := context.Background()
	spec, err := e.svc.Validate(ctx, []byte(e.doc("w", eng1, 0, "fake")))
	if w := e.svc.Warnings(ctx, spec); err != nil || len(w) != 1 || !strings.Contains(w[0], "engine runs uncapped") {
		t.Errorf("uncapped warning: %v %v", err, w)
	}
}
