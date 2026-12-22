package service_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	gpufake "github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/fake"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// The GPU clocks over the fake GPU adapter (internal/infra/gpu/fake): a device in a directory
// that logs every call the adapter would have made. The service sees only the port.

const pinned = `{"mclk":1000,"fclk":1600}`

// the fixture levels (generic numbers)
var gpuLevels = []domain.GPUDomain{{Name: "sclk", MHz: []int{600, 1500, 2500}}, {Name: "mclk", MHz: []int{400, 800, 1000}}, {Name: "fclk", MHz: []int{400, 1000, 1600}}, {Name: "socclk", MHz: []int{600, 900, 1200}}}

var pinnedSetting = domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {1000}, "fclk": {1600}}}

func (e *env) gpuDir() string { return filepath.Join(e.fake, "gpu") }

// gpuEnv is a queue with the feature on, a fake GPU in "auto", no settle wait, and a fast
// sampler.
func gpuEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.cfg.Policy.GPUClocks = true
	e.cfg.GPUSettle = 0
	e.cfg.GPUSample = 20 * time.Millisecond
	e.cfg.GPUPoll = 10 * time.Millisecond
	e.cfg.GPUVerify = 300 * time.Millisecond
	if err := gpufake.Set(e.gpuDir(), "auto", gpuLevels); err != nil {
		t.Fatal(err)
	}
	e.gpu = gpufake.New(e.gpuDir())
	e.build()
	return e
}

// gs is one step of a job document: its gpu_clocks (raw JSON, "" for none) and how long the
// stand-in tool takes per span.
type gs struct{ gpu, sleep string }

// gdoc builds a job document: top is raw JSON members for the job ("" for none).
func (e *env) gdoc(id, top string, steps ...gs) string {
	var parts []string
	for _, s := range steps {
		sleep := s.sleep
		if sleep == "" {
			sleep = "0.15"
		}
		args, _ := json.Marshal([]string{"exp1", "--marker", e.marker, "--spans", "3", "--sleep", sleep})
		step := fmt.Sprintf(`{"tool":"fake","args":%s`, args)
		if s.gpu != "" {
			step += `,"gpu_clocks":` + s.gpu
		}
		parts = append(parts, step+"}")
	}
	if top != "" {
		top = "," + top
	}
	return fmt.Sprintf(`{"id":%q,"owner":"tester","server":"baseline"%s,"steps":[%s]}`, id, top, strings.Join(parts, ","))
}

func (e *env) gpuCalls() []string { return gpufake.Calls(e.gpuDir()) }

func (e *env) gpuState() domain.GPUClockState {
	st, _ := e.gpu.Read(context.Background())
	return st
}

func (e *env) gpuLevel() string { return e.gpuState().Level }

func (e *env) gpuMarked() bool {
	_, ok, _ := e.store.GetSetting(context.Background(), "gpu_applied")
	return ok
}

func eqCalls(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("helper calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// the calls of one pinned step with {"mclk":1000,"fclk":1600}, and of its restore
var (
	applyPinned = []string{"apply manual fclk=1600 mclk=1000"}
	restoreAuto = "restore auto"
)

type sampleLine struct {
	T      float64        `json:"t"`
	TS     string         `json:"ts"`
	Level  string         `json:"level"`
	Clocks map[string]int `json:"clocks"`
}

func readSamples(t *testing.T, step domain.StepResult) []sampleLine {
	t.Helper()
	f, err := os.Open(filepath.Join(step.Out, "gpu_clocks.jsonl"))
	if err != nil {
		t.Fatalf("%s: %v", step.Name, err)
	}
	defer func() { _ = f.Close() }()
	var out []sampleLine
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l sampleLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("%s: a line is not JSON: %q", step.Name, sc.Text())
		}
		out = append(out, l)
	}
	return out
}

// A job that pins in one step and leaves another on auto, with identical server settings: the
// clocks are set after the server is healthy and before each step, read back, put back after
// each step (also between two steps that ask the same), and every step records its clocks.
func TestGPUPinnedAndAutoStepsInOneJob(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.submit(e.gdoc("ab", `"gpu_clocks":`+pinned, gs{}, gs{gpu: `"auto"`}, gs{}))
	e.runAll()
	j := e.job("ab")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "ok ok ok")
	var want []string
	for i := 0; i < 3; i++ {
		if i == 1 {
			want = append(want, "apply auto", restoreAuto) // the "auto" step: auto applied, then the baseline put back
			continue
		}
		want = append(want, applyPinned...)
		want = append(want, restoreAuto)
	}
	eqCalls(t, e.gpuCalls(), want)
	eq(t, "level at the end", e.gpuLevel(), "auto")
	if e.gpuMarked() {
		t.Error("the applied mark is still set")
	}

	for i, step := range j.Run.Steps {
		g := step.GPU
		if g == nil || g.Requested == nil {
			t.Fatalf("step %d has no gpu_clocks record: %+v", i+1, g)
		}
		samples := readSamples(t, step)
		if len(samples) < 3 || g.Samples != len(samples) {
			t.Errorf("step %d: %d samples, record says %d", i+1, len(samples), g.Samples)
		}
		prev := -1.0
		for _, s := range samples {
			if s.T < prev || s.T < 0 {
				t.Errorf("step %d: t goes %v then %v", i+1, prev, s.T)
			}
			prev = s.T
			if _, err := time.Parse(time.RFC3339Nano, s.TS); err != nil {
				t.Errorf("step %d: ts %q: %v", i+1, s.TS, err)
			}
		}
		if prev <= samples[0].T {
			t.Errorf("step %d: t does not advance", i+1)
		}
		// the summary is what the samples say
		minM, maxM, sum := 1e9, 0.0, 0.0
		for _, s := range samples {
			m := float64(s.Clocks["mclk"])
			minM, maxM, sum = min(minM, m), max(maxM, m), sum+m
		}
		st := g.Summary.Clocks["mclk"]
		if st.Min != minM || st.Max != maxM || st.Mean < sum/float64(len(samples))-0.06 || st.Mean > sum/float64(len(samples))+0.06 {
			t.Errorf("step %d: summary %+v, samples min %v max %v mean %v", i+1, st, minM, maxM, sum/float64(len(samples)))
		}
		if i == 1 {
			eq(t, "auto step level", samples[0].Level, "auto")
			eq(t, "auto step mclk", samples[0].Clocks["mclk"], 400)
			if g.Applied == nil || g.Applied.Level != "auto" || len(g.Applied.Clocks) != 0 {
				t.Errorf("auto step applied: %+v", g.Applied)
			}
			continue
		}
		// the first sample is after the apply and the settle: the step starts on the pinned clocks
		eq(t, "pinned level", samples[0].Level, "manual")
		eq(t, "pinned mclk", samples[0].Clocks["mclk"], 1000)
		eq(t, "pinned fclk", samples[0].Clocks["fclk"], 1600)
		if g.Applied == nil || g.Applied.Level != "manual" || len(g.Applied.Clocks["mclk"]) != 1 || g.Applied.Clocks["mclk"][0] != 1000 || len(g.Applied.Clocks) != 2 {
			t.Errorf("step %d applied: %+v", i+1, g.Applied)
		}
		if st.Min != 1000 || st.Max != 1000 || g.Summary.Clocks["fclk"].Mean != 1600 {
			t.Errorf("pinned summary: %+v", g.Summary)
		}
	}
	// the finish posts say what each step asked for, in ids and numbers
	clocks := map[string]string{}
	for _, n := range e.note.all() {
		if strings.HasPrefix(n.Title, "nexus step finished ab/") {
			clocks[n.Title] = fmt.Sprint(n.Body["clocks"])
		}
	}
	eq(t, "step 1 post", clocks["nexus step finished ab/"+j.Run.Steps[0].Name], "fclk:1600+mclk:1000")
	eq(t, "step 2 post", clocks["nexus step finished ab/"+j.Run.Steps[1].Name], "auto")
	e.assertBaseline()
}

// A step's own setting replaces the job's; a step with none in a job that sets none anywhere
// is not touched.
func TestGPUStepOverridesTheJobsSetting(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.submit(e.gdoc("ov", `"gpu_clocks":{"sclk":600}`, gs{gpu: `{"mclk":800}`}))
	e.runAll()
	// the step's {"mclk":800} replaced the job's {"sclk":600}: sclk is not pinned at all
	eqCalls(t, e.gpuCalls(), []string{"apply manual mclk=800", restoreAuto})
}

// A step that cannot be set as asked does not run; the baseline is restored; the job goes on
// with its next step under the usual rules for a failed step.
func TestGPUMismatchAndApplyFailuresDoNotRunTheStep(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, inject, code string
	}{
		{"mismatch", "x", domain.CodeGPUMismatch}, // the apply is accepted and does nothing
		{"apply", "", domain.CodeGPUApply},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := gpuEnv(t)
			if c.inject != "" {
				e.write("gpu/ignore", c.inject)
			} else {
				e.write("gpu/fail", "apply manual\n")
			}
			e.submit(e.gdoc("bad", "", gs{gpu: pinned}, gs{gpu: `"auto"`}))
			e.runAll()
			j := e.job("bad")
			eq(t, "state", j.State, domain.JobFailed)
			eq(t, "error", j.Error, domain.CodeStepFailed)
			eq(t, "outcomes", outcomes(j), "failed ok")
			first := j.Run.Steps[0]
			eq(t, "step error", first.Error, c.code)
			if first.Exit != nil {
				t.Errorf("the step has an exit status: it ran")
			}
			if _, err := os.Stat(filepath.Join(first.Out, "invocations")); err == nil {
				t.Error("the tool ran although the clocks were not as asked")
			}
			if _, err := os.Stat(filepath.Join(j.Run.Steps[1].Out, "invocations")); err != nil {
				t.Error("the next step did not run")
			}
			eq(t, "level", e.gpuLevel(), "auto")
			if e.gpuMarked() {
				t.Error("the clocks were left marked as applied")
			}
			if calls := e.gpuCalls(); calls[len(calls)-1] != restoreAuto {
				t.Errorf("the baseline was not written back: %v", calls)
			}
			e.assertBaseline()
		})
	}
}

// A level that does not show (ignored write) is a mismatch too.
func TestGPULevelMismatch(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.write("gpu/ignore", "")
	e.submit(e.gdoc("lv", "", gs{gpu: `{"performance_level":"high"}`}))
	e.runAll()
	eq(t, "step error", e.job("lv").Run.Steps[0].Error, domain.CodeGPUMismatch)
}

// Every way a step ends puts the baseline back: cancel, timeout, the memory guard, a pause.
func TestGPURestoredWhateverEndsTheStep(t *testing.T) {
	t.Parallel()
	slow := gs{gpu: pinned, sleep: "0.4"}
	t.Run("cancel", func(t *testing.T) {
		e := gpuEnv(t)
		e.submit(e.gdoc("c", "", slow))
		e.run(e.queueEmpty, func() {
			if _, err := e.svc.Cancel(context.Background(), "c"); err != nil {
				t.Error(err)
			}
		})
		eq(t, "state", e.job("c").State, domain.JobCancelled)
		eqCalls(t, e.gpuCalls(), append(append([]string{}, applyPinned...), restoreAuto))
		eq(t, "level", e.gpuLevel(), "auto")
		eq(t, "marked", e.gpuMarked(), false)
	})
	t.Run("timeout", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Policy.DefaultGuards.StepTimeoutMin = 0.01
		e.cfg.Policy.GPUClocks = true
		e.cfg.GPUSample, e.cfg.GPUPoll = 20*time.Millisecond, 10*time.Millisecond
		_ = gpufake.Set(e.gpuDir(), "auto", gpuLevels)
		e.gpu = gpufake.New(e.gpuDir())
		e.build()
		e.submit(e.gdoc("to", "", slow))
		e.runAll()
		j := e.job("to")
		eq(t, "outcome", outcomes(j), domain.OutcomeTimeout)
		eqCalls(t, e.gpuCalls(), append(append([]string{}, applyPinned...), restoreAuto))
		eq(t, "level", e.gpuLevel(), "auto")
		eq(t, "marked", e.gpuMarked(), false)
		if j.Run.Steps[0].GPU == nil || j.Run.Steps[0].GPU.Samples == 0 {
			t.Error("a stopped step has no samples recorded")
		}
	})
	t.Run("guard", func(t *testing.T) {
		e := gpuEnv(t)
		e.submit(e.gdoc("g", "", slow))
		e.run(e.queueEmpty, func() { e.write("mem_available_gib", "2.5") })
		eq(t, "outcome", outcomes(e.job("g")), domain.OutcomeGuard)
		eq(t, "level", e.gpuLevel(), "auto")
		eq(t, "marked", e.gpuMarked(), false)
	})
	t.Run("pause", func(t *testing.T) {
		e := gpuEnv(t)
		e.submit(e.gdoc("p", "", slow))
		e.run(e.is("p", domain.JobPaused), func() {
			if _, err := e.svc.PauseJob(context.Background(), "p", "now", ""); err != nil {
				t.Error(err)
			}
		})
		eq(t, "outcome", outcomes(e.job("p")), domain.OutcomePaused)
		eqCalls(t, e.gpuCalls(), append(append([]string{}, applyPinned...), restoreAuto))
		eq(t, "level while paused", e.gpuLevel(), "auto")
		eq(t, "marked", e.gpuMarked(), false)
		// the resumed step sets the clocks again before it runs
		if _, err := e.svc.ResumeJob(context.Background(), "p"); err != nil {
			t.Fatal(err)
		}
		e.run(func() bool { return e.job("p").State == domain.JobDone && e.queueEmpty() }, nil)
		calls := e.gpuCalls()
		eq(t, "calls after the resume", len(calls), 2*(len(applyPinned)+1))
		eq(t, "level", e.gpuLevel(), "auto")
	})
}

// A restore that cannot be verified is a halt with the code gpu_clocks_restore and an
// urgent post. The clocks stay marked until the restore works; clearing the halt retries it.
func TestGPURestoreFailureHalts(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.write("gpu/fail", "restore\n")
	e.submit(e.gdoc("rf", "", gs{gpu: pinned}, gs{gpu: pinned}))
	e.run(func() bool { return e.halted() != "" }, nil)
	eq(t, "halted", e.halted(), domain.CodeGPURestore)
	j := e.job("rf")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeGPURestore)
	eq(t, "outcomes", outcomes(j), "ok skipped")
	if !e.gpuMarked() {
		t.Error("the clocks are not marked as applied although they were not restored")
	}
	var urgent *domain.Notification
	for _, n := range e.note.all() {
		if n.Title == "nexus HALTED gpu_clocks_restore" {
			n := n
			urgent = &n
		}
	}
	if urgent == nil || urgent.Priority != 5 {
		t.Fatalf("the urgent post: %+v (posts: %v)", urgent, e.note.titles())
	}
	// fixed and cleared: the clocks are put back
	_ = os.Remove(filepath.Join(e.gpuDir(), "fail"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	if _, err := e.svc.Unhalt(context.Background()); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(15 * time.Second); (e.gpuMarked() || e.gpuLevel() != "auto") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	cancel()
	<-done
	eq(t, "level", e.gpuLevel(), "auto")
	eq(t, "marked", e.gpuMarked(), false)
}

// A job without gpu_clocks never makes a call to the GPU helper, never marks anything, and
// a daemon that never applied anything writes nothing at start.
func TestGPUJobWithoutClocksTouchesNothing(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.add("plain", base, 0)
	e.runAll()
	eq(t, "state", e.job("plain").State, domain.JobDone)
	if calls := e.gpuCalls(); len(calls) != 0 {
		t.Errorf("helper calls: %v", calls)
	}
	if e.gpuMarked() {
		t.Error("marked")
	}
	st := e.job("plain").Run.Steps[0]
	if st.GPU != nil || st.Error != "" {
		t.Errorf("a gpu record on a step that set none: %+v", st.GPU)
	}
	if _, err := os.Stat(filepath.Join(st.Out, "gpu_clocks.jsonl")); err == nil {
		t.Error("samples were taken for a job that set no clocks")
	}
	for _, n := range e.note.all() {
		if _, has := n.Body["clocks"]; has {
			t.Errorf("a post mentions clocks: %+v", n)
		}
	}
}

// With nothing marked at start, the current level is the baseline; it is what is put back.
func TestGPUBaselineIsWhatTheDeviceHadAtStart(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	if err := gpufake.Set(e.gpuDir(), "high", gpuLevels); err != nil {
		t.Fatal(err)
	}
	e.submit(e.gdoc("hb", "", gs{gpu: pinned}))
	e.runAll()
	eq(t, "level", e.gpuLevel(), "high")
	calls := e.gpuCalls()
	eq(t, "last call", calls[len(calls)-1], "restore high")
	if len(calls) != len(applyPinned)+1 {
		t.Errorf("calls %v", calls)
	}
}

// A daemon that finds clocks marked as applied and no running step puts them back at start.
func TestGPURestartWithMarkAndNoStepRestores(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	ctx := context.Background()
	_ = e.store.SetSetting(ctx, "gpu_baseline", `{"level":"auto"}`)
	_ = e.store.SetSetting(ctx, "gpu_applied", `{"job":"gone","step":0,"at":"2026-01-01T00:00:00Z"}`)
	_ = e.gpu.Apply(ctx, pinnedSetting)
	before := len(e.gpuCalls())
	e.run(func() bool { return !e.gpuMarked() && e.gpuLevel() == "auto" }, nil)
	eq(t, "calls", strings.Join(e.gpuCalls()[before:], "|"), restoreAuto)
	eq(t, "level", e.gpuLevel(), "auto")
}

// heldProc is a step an earlier daemon started that is still running.
type heldProc struct{ done chan struct{} }

func (heldProc) PID() int { return 4242 }
func (heldProc) Handle() domain.StepHandle {
	return domain.StepHandle{PID: 4242, Status: "status.json"}
}
func (h heldProc) Done() <-chan struct{} { return h.done }
func (heldProc) ExitCode() int           { return 0 }
func (heldProc) Stop(context.Context)    {}
func (r heldRunner) Detached() bool      { return true }
func (r heldRunner) Attach(context.Context, domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	return r.proc, domain.StepRunning
}

type heldRunner struct {
	steprun.Runner
	proc heldProc
}

// A daemon that restarts while a pinned step still runs keeps the clocks, goes on sampling,
// and puts the baseline back only when that step ends.
func TestGPURestartWithARunningPinnedStepKeepsTheClocks(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	ctx := context.Background()
	spec, err := domain.ParseJob([]byte(e.gdoc("held", "", gs{gpu: pinned})), e.cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	j := &domain.Job{ID: "held", Owner: "tester", Attempt: 1, State: domain.JobPending, ServerKey: spec.Server.Key(), Spec: *spec}
	if err := e.store.CreateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetJobState(ctx, "held", domain.JobRunning); err != nil {
		t.Fatal(err)
	}
	name := domain.StepName(0, spec.Steps[0])
	dir := filepath.Join(e.cfg.ResultsRoot, "held")
	started := time.Now().UTC().Add(-time.Minute)
	j.State, j.StartedAt = domain.JobRunning, &started
	j.Run = domain.RunRecord{Results: dir, Steps: []domain.StepResult{{Name: name, Tool: "fake", Outcome: domain.OutcomeRunning, PID: 4242, StatusFile: "status.json",
		Out: filepath.Join(dir, name), Log: filepath.Join(dir, name+".log"), StartedAt: &started, GPU: &domain.GPURecord{Requested: spec.Steps[0].GPUClocks}}}}
	if err := e.store.UpdateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	// the clocks as the earlier daemon left them: pinned, marked, baseline known
	_ = e.store.SetSetting(ctx, "gpu_baseline", `{"level":"auto"}`)
	_ = e.store.SetSetting(ctx, "gpu_applied", `{"job":"held","step":0,"at":"2026-01-01T00:00:00Z"}`)
	_ = e.gpu.Apply(ctx, pinnedSetting)
	before := len(e.gpuCalls())

	proc := heldProc{done: make(chan struct{})}
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: e.logs}, nil))
	e.svc, e.runner = service.New(e.cfg, service.Deps{Store: e.store, Machine: e.mach, GPU: e.gpu, Server: gufo.New(e.cfg.Policy.ServerBaseURL, "/health"),
		Notifier: e.note, Steps: heldRunner{proc: proc}, Spans: results.Reader{}, Log: log})

	rctx, cancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() { e.runner.Run(rctx); close(runDone) }()
	samples := func() int {
		b, _ := os.ReadFile(filepath.Join(dir, name, "gpu_clocks.jsonl"))
		return strings.Count(string(b), "\n")
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				cancel()
				<-runDone
				t.Fatalf("timed out: %s\n%s", what, e.logs.String())
			}
		}
	}
	wait("the step to be taken over and sampled", func() bool { return samples() >= 3 })
	eq(t, "level while the step runs", e.gpuLevel(), "manual")
	eq(t, "calls while the step runs", len(e.gpuCalls()), before)
	if !e.gpuMarked() {
		t.Error("the mark was cleared while the step runs")
	}
	q, err := e.svc.Queue(ctx)
	if err != nil || q.GPUClocks == nil || !q.GPUClocks.Pinned || !q.GPUClocks.Sampling || q.GPUClocks.Requested == nil || q.GPUClocks.Requested.Short() != "fclk 1600 mclk 1000" {
		t.Errorf("queue state while pinned: %+v %v", q.GPUClocks, err)
	}
	close(proc.done) // the step ends
	wait("the job to finish", func() bool { return e.job("held").State == domain.JobDone })
	wait("the clocks to be restored", func() bool { return !e.gpuMarked() })
	cancel()
	<-runDone
	eq(t, "level", e.gpuLevel(), "auto")
	eq(t, "calls", strings.Join(e.gpuCalls()[before:], "|"), restoreAuto)
	st := e.job("held").Run.Steps[0]
	if st.GPU == nil || st.GPU.Samples < 3 || st.GPU.Summary.Clocks["mclk"].Max != 1000 || st.Attached != 1 {
		t.Errorf("step record: %+v attached %d", st.GPU, st.Attached)
	}
}

// Validation: one place for REST, MCP and CLI. The refusals name what is wrong.
func TestGPUValidationAtSubmit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := gpuEnv(t)
	refuse := func(what, doc, want string) {
		t.Helper()
		_, err := e.svc.Submit(ctx, []byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal with %q", what, err, want)
		}
		if _, err := e.svc.Validate(ctx, []byte(doc)); err == nil {
			t.Errorf("%s: validate accepted it", what)
		}
	}
	refuse("an MHz the device lacks", e.gdoc("v1", "", gs{gpu: `{"mclk":900}`}), "mclk: 900 MHz is not a level of this device (offered: 400, 800, 1000)")
	refuse("job level", e.gdoc("v2", `"gpu_clocks":{"sclk":[600,601]}`, gs{}), "gpu_clocks.sclk: 601 MHz")
	refuse("empty object", e.gdoc("v3", "", gs{gpu: `{}`}), "an empty object")
	refuse("clocks with a level", e.gdoc("v4", "", gs{gpu: `{"performance_level":"low","mclk":800}`}), "not low")
	refuse("a background job", `{"owner":"o","lane":"background","gpu_clocks":"auto","steps":[{"tool":"fetch","args":["exp1"]}]}`, "background job may not set GPU clocks")
	for _, ok := range []string{pinned, `"auto"`, `{"performance_level":"manual"}`, `{"mclk":[800,1000]}`} {
		if _, err := e.svc.Validate(ctx, []byte(e.gdoc("fine", "", gs{gpu: ok}))); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// the dry run goes through the same check
	if _, err := e.svc.DryRun(ctx, []byte(e.gdoc("dry", "", gs{gpu: `{"mclk":900}`}))); err == nil {
		t.Error("a dry run accepted an MHz the device lacks")
	}
}

func TestGPUDisabledAndUnavailableRefuseTheJobsButNotTheRest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("disabled", func(t *testing.T) {
		e := newEnv(t) // the policy's gpu_clocks is off
		_, err := e.svc.Submit(ctx, []byte(e.gdoc("off", "", gs{gpu: `"auto"`})))
		if err == nil || !strings.Contains(err.Error(), "gpu_clocks.driver is none") {
			t.Errorf("%v", err)
		}
		q, err := e.svc.Queue(ctx)
		if err != nil || q.GPUClocks != nil {
			t.Errorf("a queue state with the feature off carries gpu_clocks: %+v", q.GPUClocks)
		}
	})
	for name, setup := range map[string]func(e *env){
		"no device":      func(e *env) { _ = os.RemoveAll(e.gpuDir()) },
		"helper missing": func(e *env) { e.write("gpu/unavailable", "helper_missing\n") },
	} {
		t.Run(name, func(t *testing.T) {
			e := gpuEnv(t)
			setup(e)
			_, err := e.svc.Submit(ctx, []byte(e.gdoc("un", "", gs{gpu: `"auto"`})))
			if err == nil || !strings.Contains(err.Error(), "GPU clocks cannot be set now") {
				t.Fatalf("%v", err)
			}
			q, _ := e.svc.Queue(ctx)
			if q.GPUClocks == nil || q.GPUClocks.Available || q.GPUClocks.Reason == "" {
				t.Errorf("queue state: %+v", q.GPUClocks)
			}
			// everything else runs as usual
			e.add("plain", base, 0)
			e.runAll()
			eq(t, "plain job", e.job("plain").State, domain.JobDone)
			if !strings.Contains(e.logs.String(), "gpu_clocks is enabled but cannot be used") {
				t.Error("no warning in the log")
			}
		})
	}
}

// The queue state shows the device while idle (level and active MHz) and, while a pinned
// step runs, that nexus has a setting applied and what the running step asked.
func TestGPUQueueState(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	ctx := context.Background()
	q, err := queueRead(ctx, e.svc)
	if err != nil || q.GPUClocks == nil || !q.GPUClocks.Available || q.GPUClocks.Level != "auto" || q.GPUClocks.Clocks["mclk"] != 400 || q.GPUClocks.Pinned {
		t.Fatalf("idle: %+v %v", q.GPUClocks, err)
	}
	e.submit(e.gdoc("qs", "", gs{gpu: pinned, sleep: "0.3"}))
	var mu sync.Mutex
	var seen *domain.GPUQueue
	e.run(e.queueEmpty, func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			q, err := queueRead(ctx, e.svc)
			if err == nil && q.GPUClocks != nil && q.GPUClocks.Sampling && q.GPUClocks.Clocks["mclk"] == 1000 {
				mu.Lock()
				seen = q.GPUClocks
				mu.Unlock()
				return
			}
		}
	})
	if seen == nil || !seen.Pinned || seen.Level != "manual" || seen.Requested == nil || seen.Requested.Short() != "fclk 1600 mclk 1000" || seen.Clocks["fclk"] != 1600 {
		t.Errorf("while pinned: %+v", seen)
	}
	q, _ = queueRead(ctx, e.svc)
	if q.GPUClocks.Pinned || q.GPUClocks.Sampling || q.GPUClocks.Requested != nil {
		t.Errorf("after the step: %+v", q.GPUClocks)
	}
}

// Nothing in the service knows the clock names: a device that calls its clocks something else
// is validated, applied, sampled and summarized the same way.
func TestGPUOtherClockNames(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	if err := gpufake.Set(e.gpuDir(), "auto", []domain.GPUDomain{{Name: "gfx", MHz: []int{210, 900, 1410}}, {Name: "mem", MHz: []int{5001}}}); err != nil {
		t.Fatal(err)
	}
	e.submit(e.gdoc("names", "", gs{gpu: `{"gfx":1410}`}))
	if _, err := e.svc.Validate(context.Background(), []byte(e.gdoc("bad", "", gs{gpu: `{"mclk":800}`}))); err == nil || !strings.Contains(err.Error(), "mclk: this device has no such clock (offered: gfx, mem)") {
		t.Errorf("an unknown clock: %v", err)
	}
	e.runAll()
	j := e.job("names")
	eq(t, "state", j.State, domain.JobDone)
	st := j.Run.Steps[0].GPU
	if st == nil || st.Summary == nil || st.Summary.Clocks["gfx"].Max != 1410 || st.Summary.Clocks["mem"].Max != 5001 {
		t.Errorf("record: %+v", st)
	}
	eqCalls(t, e.gpuCalls(), []string{"apply manual gfx=1410", restoreAuto})
}

// readStub wraps the GPU port and counts, and can fail, the reads the queue state makes.
type readStub struct {
	domain.GPUClocker
	mu    sync.Mutex
	reads int
	fail  bool
}

func (s *readStub) Read(ctx context.Context) (domain.GPUClockState, error) {
	s.mu.Lock()
	s.reads++
	fail := s.fail
	s.mu.Unlock()
	if fail {
		return domain.GPUClockState{}, fmt.Errorf("sysfs: read failed")
	}
	return s.GPUClocker.Read(ctx)
}

func (s *readStub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// With nothing sampled the queue state shows what the port reads (also while a job without
// clocks runs), reuses a reading for about two seconds, and says "clocks_unreadable" when
// the reading fails, without level or clocks.
func TestGPUQueueIdleRead(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	stub := &readStub{GPUClocker: e.gpu}
	e.gpu = stub
	e.build()
	// the cache's clock is stepped past the cache time instead of sleeping through it
	var clockMu sync.Mutex
	var ahead time.Duration
	service.SetGPUClockForTest(e.runner, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return time.Now().Add(ahead)
	})
	pastCache := func() {
		clockMu.Lock()
		ahead += 2100 * time.Millisecond
		clockMu.Unlock()
	}
	ctx := context.Background()
	q, err := queueRead(ctx, e.svc)
	if err != nil || q.GPUClocks == nil || q.GPUClocks.Level != "auto" || q.GPUClocks.Clocks["sclk"] != 600 || q.GPUClocks.Reason != "" || q.GPUClocks.Pinned || q.GPUClocks.Sampling {
		t.Fatalf("idle read: %+v %v", q.GPUClocks, err)
	}
	for i := 0; i < 5; i++ {
		_, _ = queueRead(ctx, e.svc)
	}
	eq(t, "reads within the cache time", stub.count(), 1)
	pastCache()
	_, _ = queueRead(ctx, e.svc)
	eq(t, "reads after it", stub.count(), 2)

	// a failing read: the reason, no dashes' worth of data
	stub.mu.Lock()
	stub.fail = true
	stub.mu.Unlock()
	pastCache()
	q, _ = queueRead(ctx, e.svc)
	if g := q.GPUClocks; g == nil || !g.Available || g.Reason != "clocks_unreadable" || g.Level != "" || len(g.Clocks) != 0 || len(g.Domains) == 0 {
		t.Fatalf("unreadable: %+v", g)
	}
	n := stub.count()
	_, _ = queueRead(ctx, e.svc)
	eq(t, "a failure is cached too", stub.count(), n)
}

// A running job that sets no clocks does not stop the status from showing the device.
func TestGPUQueueReadWhileJobRuns(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	e.submit(e.gdoc("plain-run", "", gs{sleep: "0.3"}))
	var mu sync.Mutex
	var seen *domain.GPUQueue
	e.run(e.queueEmpty, func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			q, err := queueRead(context.Background(), e.svc)
			if err == nil && q.CurrentJob == "plain-run" {
				mu.Lock()
				seen = q.GPUClocks
				mu.Unlock()
				return
			}
		}
	})
	if seen == nil || seen.Level != "auto" || seen.Clocks["mclk"] != 400 || seen.Sampling || seen.Pinned {
		t.Errorf("while a plain job runs: %+v", seen)
	}
}
