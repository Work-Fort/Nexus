package service_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Engine containers: the command names and labels the container; a container that outlives
// the unit is stopped and removed by name and the machine is asked to confirm; a container
// that nothing removes halts the runner and keeps the baseline server from starting.

// plantContainer puts a container on the fake machine, as one a lost unit would leave.
func (e *env) plantContainer(name, engine, job, image string, running bool) {
	e.t.Helper()
	dir := filepath.Join(e.fake, "containers")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"name": name, "image": image, "engine": engine, "job": job, "running": running})
	if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// containers lists the names of the containers on the fake machine.
func (e *env) containers() []string {
	files, _ := filepath.Glob(filepath.Join(e.fake, "containers", "*.json"))
	var out []string
	for _, f := range files {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	sort.Strings(out)
	return out
}

func (e *env) haltDetail() string {
	v, _, _ := e.store.GetSetting(context.Background(), "halted_detail")
	return v
}

// The engine's command has the name and the labels, the record has the container's name, and
// a unit that takes its container with it is a clean stop.
func TestEngineArgvNamesAndLabelsTheContainer(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.add("named_job.1", env1, 5, "--spans", "2", "--sleep", "0.2")
	e.runAll()
	j := e.job("named_job.1")
	starts := e.engineStarts()
	if len(starts) != 1 {
		t.Fatalf("starts: %v", starts)
	}
	argv := strings.Join(starts[0], " ")
	for _, want := range []string{"--name nexus-engine-", "--label nexus.engine=env-engine", "--label nexus.job="} {
		if !strings.Contains(argv, want) {
			t.Errorf("the command lacks %q: %s", want, argv)
		}
	}
	eq(t, "the record's container", j.Run.EngineContainer, "nexus-engine-named_job.1")
	eq(t, "how it stopped", j.Run.EngineStop, domain.StopClean)
	if got := e.containers(); len(got) != 0 {
		t.Errorf("containers left: %v", got)
	}
}

// The container is still running when the unit is gone (the incident): the queue stops it by
// name, the server in it goes, the baseline comes back, and the record says "stopped".
func TestContainerThatOutlivesTheUnitIsStopped(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.write("container_survives_unit", "")
	e.add("lingers", env1, 5, "--spans", "2", "--sleep", "0.2")
	e.runAll()
	j := e.job("lingers")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "how it stopped", j.Run.EngineStop, domain.StopStopped)
	eq(t, "container", j.Run.EngineContainer, "nexus-engine-lingers")
	if got := e.containers(); len(got) != 0 {
		t.Errorf("containers left: %v", got)
	}
	if log := e.read("engine.log"); !strings.Contains(log, "container-stop nexus-engine-lingers") || strings.Contains(log, "container-rm") {
		t.Errorf("engine log:\n%s", log)
	}
	e.engineGone()
	e.assertBaseline()
}

// A container that podman stop does not end is removed by force.
func TestContainerThatSurvivesStopIsForced(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.write("container_survives_unit", "")
	e.write("container_survives_stop", "")
	e.add("stubborn", env1, 5, "--spans", "2", "--sleep", "0.2")
	e.runAll()
	j := e.job("stubborn")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "how it stopped", j.Run.EngineStop, domain.StopForced)
	if log := e.read("engine.log"); !strings.Contains(log, "container-rm nexus-engine-stubborn") {
		t.Errorf("engine log:\n%s", log)
	}
	e.engineGone()
	e.assertBaseline()
}

// A container that nothing removes halts the runner with engine_stop_failed and a detail that
// names it; Gufo is not started beside it; the job's record says the stop failed. The operator
// clears the cause and unhalts: the removal is tried first, and the baseline comes back.
func TestContainerThatCannotBeRemovedHaltsAndUnhaltRetries(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	for _, sw := range []string{"container_survives_unit", "container_survives_stop", "container_survives_all"} {
		e.write(sw, "")
	}
	e.add("stuck", env1, 5, "--spans", "2", "--sleep", "0.2")
	stop := e.startRunner()
	defer stop()
	e.await("the halt", func() bool { return e.halted() == domain.CodeEngineStopFailed }, stop)
	j := e.job("stuck")
	eq(t, "how it stopped", j.Run.EngineStop, domain.StopFailed)
	if d := e.haltDetail(); !strings.Contains(d, "nexus-engine-stuck") {
		t.Errorf("halt detail %q", d)
	}
	q, err := e.svc.Queue(context.Background())
	if err != nil || q.Halted != domain.CodeEngineStopFailed || !strings.Contains(q.HaltedDetail, "nexus-engine-stuck") {
		t.Errorf("queue: %+v %v", q, err)
	}
	if strings.TrimSpace(e.read("state")) == "active" {
		t.Error("the baseline server was started beside the container")
	}
	if strings.Contains(e.logs.String(), "baseline verified") {
		t.Errorf("the baseline was called verified with a container left:\n%s", e.logs.String())
	}
	// the operator fixes the machine; unhalt says what is tried first
	for _, sw := range []string{"container_survives_unit", "container_survives_stop", "container_survives_all"} {
		if err := os.Remove(filepath.Join(e.fake, sw)); err != nil {
			t.Fatal(err)
		}
	}
	res, err := e.svc.Unhalt(context.Background())
	if err != nil || res.Halted != domain.CodeEngineStopFailed || !strings.Contains(res.Message, "containers are stopped and removed first") {
		t.Fatalf("unhalt: %+v %v", res, err)
	}
	e.await("the container to go and the baseline to return", func() bool { return len(e.containers()) == 0 && e.health() == 200 && e.halted() == "" }, stop)
	stop()
	if d := e.haltDetail(); d != "" {
		t.Errorf("the detail outlived the halt: %q", d)
	}
	e.assertBaseline()
}

// A halt for another reason while a container sticks is the container's halt: it is what the
// operator has to look at.
func TestStrayContainerThatCannotBeRemovedHaltsAtStartup(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.write("container_survives_all", "")
	e.plantContainer("nexus-engine-ghost", "env-engine", "ghost", "localhost/example-engine:v1", true)
	stop := e.startRunner()
	defer stop()
	e.await("the halt", func() bool { return e.halted() == domain.CodeEngineStopFailed }, stop)
	stop()
	if !strings.Contains(e.haltDetail(), "nexus-engine-ghost") {
		t.Errorf("detail %q", e.haltDetail())
	}
	if strings.Contains(e.logs.String(), "baseline verified") {
		t.Errorf("the baseline was verified with a container left:\n%s", e.logs.String())
	}
}

// At start a daemon removes the containers no job owns, tells the operator, leaves a container
// that only runs an engine's image alone, and spares the container of the job it takes over,
// which goes at the end of that job.
func TestSweepAtStartupSparesTheTakenOverJobsContainer(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.persistEngineJob("held")
	e.plantContainer("nexus-engine-held", "llama-server", "held", "localhost/llamacpp-test:t1", true)
	e.plantContainer("nexus-engine-old", "llama-server", "old", "localhost/llamacpp-test:t0", true)
	e.plantContainer("nexus-engine-unlabelled", "", "", "localhost/llamacpp-test:t0", false)
	e.plantContainer("hand-made", "", "", "localhost/llamacpp-test:t2", true)
	e.plantContainer("unrelated", "", "", "docker.io/library/alpine:3", true)
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over", func() bool { return e.job("held").Run.Steps[0].Attached == 1 }, stop)
	e.await("the sweep", func() bool { return len(e.containers()) == 3 }, stop)
	eq(t, "containers while the job runs", strings.Join(e.containers(), ","), "hand-made,nexus-engine-held,unrelated")
	if !e.engineActive() || e.engineCount("stop") != 0 {
		t.Errorf("the sweep touched the engine of the job: %v", e.engineLog())
	}
	q, err := e.svc.Queue(context.Background())
	if err != nil || len(q.EngineSweeps) != 2 {
		t.Fatalf("the queue's sweeps: %+v %v", q.EngineSweeps, err)
	}
	var names []string
	for _, s := range q.EngineSweeps {
		names = append(names, s.Container)
	}
	sort.Strings(names)
	eq(t, "removed", strings.Join(names, ","), "nexus-engine-old,nexus-engine-unlabelled")
	if !strings.Contains(e.logs.String(), "a container runs an engine's image but the queue did not start it") {
		t.Errorf("the lookalike was not reported:\n%s", e.logs.String())
	}
	close(proc.done)
	e.await("the job to end", func() bool { return e.job("held").State == domain.JobDone }, stop)
	e.await("the baseline", func() bool { return e.health() == 200 && !e.engineActive() }, stop)
	stop()
	eq(t, "containers at the end", strings.Join(e.containers(), ","), "hand-made,unrelated")
	eq(t, "how the job's engine stopped", e.job("held").Run.EngineStop, domain.StopStopped)
	e.engineGone()
}

// A stray container is removed before an engine starts, whatever the units say.
func TestStrayContainerIsRemovedBeforeAnEngineStarts(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.plantContainer("nexus-engine-left-over", "env-engine", "earlier", "localhost/example-engine:v1", true)
	e.add("fresh", env1, 5, "--spans", "2", "--sleep", "0.2")
	var during []string
	e.run(e.queueEmpty, func() { during = e.containers() })
	eq(t, "state", e.job("fresh").State, domain.JobDone)
	eq(t, "during the job", strings.Join(during, ","), "nexus-engine-fresh")
	if len(e.containers()) != 0 {
		t.Errorf("containers left: %v", e.containers())
	}
	e.assertBaseline()
}
