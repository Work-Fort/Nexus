package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const (
	envUnit = "nexus-env-engine.service"
	envRef  = "localhost/example-engine:v1"
	env1    = `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"4096","EXAMPLE_MODEL_FILE":"w/m.bin"},"memory_gib":8}`
)

// envEngineEnv is the scratch queue with both engines' images, and the directories of the
// env engine's model on the machine.
func envEngineEnv(t *testing.T) *env {
	t.Helper()
	e := engineEnv(t)
	e.write("images", e.read("images")+envRef+"\n")
	e.mkdirs("fam/var", "fam/var/tokenizer", "fam/var/w")
	return e
}

// mkdirs makes directories under the models root of the fake machine.
func (e *env) mkdirs(rels ...string) {
	e.t.Helper()
	for _, rel := range rels {
		if err := os.MkdirAll(filepath.Join(e.fake, "fs", "path", "to", "models", rel), 0o755); err != nil {
			e.t.Fatal(err)
		}
	}
}

// engineStarts returns the argv of every start in the engine log.
func (e *env) engineStarts() [][]string {
	var out [][]string
	for _, l := range strings.Split(e.read("engine.log"), "\n") {
		f := strings.SplitN(l, " ", 3)
		if len(f) == 3 && f[0] == "start" {
			var argv []string
			if err := json.Unmarshal([]byte(f[2]), &argv); err != nil {
				e.t.Fatal(err)
			}
			out = append(out, argv)
		}
	}
	return out
}

// A job on the env engine: the one directory is mounted at /models, the tokenizer read-only
// at /tokenizer, the variables are -e words, the publish maps the host port to the
// container's other port, and the health is asked at the host's address (the base URL), not
// at the container's port. The record has the settings without any host path and the served
// model name. The engine is stopped and the baseline server is back.
func TestEnvEngineJobFullLifecycle(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	set := e.cfg.Policy.Engine("env-engine")
	if strings.HasSuffix(e.cfg.Policy.ServerBaseURL, ":"+"8731") || set.ContainerPort != 8731 {
		t.Fatalf("the test needs a container port (%d) that is not the base URL's (%s)", set.ContainerPort, e.cfg.Policy.ServerBaseURL)
	}
	e.add("envjob", env1, 5, "--spans", "3", "--sleep", "0.2")
	var seen struct {
		engine bool
		health int
	}
	e.run(e.queueEmpty, func() { seen.engine, seen.health = e.engineActive(), e.health() })
	j := e.job("envjob")
	eq(t, "state", j.State, domain.JobDone)
	if !seen.engine || seen.health != 200 {
		t.Errorf("while the step ran: engine active %v, health %d", seen.engine, seen.health)
	}
	starts := e.engineStarts()
	if len(starts) != 1 {
		t.Fatalf("starts: %v", starts)
	}
	got := strings.Join(starts[0], " ")
	for _, want := range []string{
		"-v /path/to/models/fam/var:/models:ro", "-v /path/to/models/fam/var/tokenizer:/tokenizer:ro",
		"-e EXAMPLE_CTX=4096", "-e EXAMPLE_MODEL_FILE=/models/w/m.bin", "-p 127.0.0.1:8080:8731", "--oom-score-adj 500", "--memory 8g", "--memory-swap 8g", envRef,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the argv lacks %q:\n%s", want, got)
		}
	}
	if strings.HasSuffix(got, "--port 8731") || strings.Contains(got, "llama-server") {
		t.Errorf("an env engine runs the image's own command: %s", got)
	}
	run := j.Run
	eq(t, "engine", run.Engine, "env-engine")
	eq(t, "engine image", run.EngineImage, envRef)
	eq(t, "image id", run.ImageID, domain.SHA256Text(envRef))
	eq(t, "server flags", run.ServerFlags, "EXAMPLE_CTX=4096 EXAMPLE_MODEL_FILE=/models/w/m.bin")
	if strings.Contains(run.ServerFlags, "/path/to") {
		t.Errorf("the record shows a host path: %q", run.ServerFlags)
	}
	if !reflect.DeepEqual(run.ServedModels, []string{"example-model"}) {
		t.Errorf("served models: %v (%q)", run.ServedModels, run.ServedModelsNote)
	}
	wantMounts := []domain.EngineMount{{Source: "fam/var", Target: "/models", ReadOnly: true}, {Source: "fam/var/tokenizer", Target: "/tokenizer", ReadOnly: true}}
	if !reflect.DeepEqual(run.EngineMounts, wantMounts) {
		t.Errorf("mounts: %+v", run.EngineMounts)
	}
	// the stored job keeps the relative values
	if sv := j.Spec.Server; sv.ModelsDir != "fam/var" || sv.Env["EXAMPLE_MODEL_FILE"] != "w/m.bin" {
		t.Errorf("the job's spec: %+v", sv)
	}
	if got := service.Summarize(j).ServedModels; !reflect.DeepEqual(got, []string{"example-model"}) {
		t.Errorf("the summary's served models: %v", got)
	}
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
}

// The directories of the job are checked on the machine at submit, validate and dry run, with
// symbolic links followed: a missing directory, a link that leads outside the root, and a
// missing source of an extra mount are refused; a link that stays inside is not.
func TestEnvEngineModelsDirIsChecked(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	root := filepath.Join(e.fake, "fs", "path", "to", "models")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "fam", "var"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	e.mkdirs("notok")
	doc := func(dir string) string {
		return e.doc("d-"+strings.ReplaceAll(dir, "/", "-"), `{"engine":"env-engine","image_tag":"v1","models_dir":"`+dir+`","env":{"EXAMPLE_CTX":"4096"}}`, 0, "fake")
	}
	for _, tc := range []struct{ dir, want string }{
		{"fam/var", ""},
		{"alias", ""}, // a link inside the root
		{"fam/missing", "is not a directory under the models root"},
		{"escape", "resolves to a place outside the models root"},
		{"notok", "tokenizer under notok"}, // the extra mount's source is missing
	} {
		for what, call := range map[string]func() error{
			"validate": func() error { _, err := e.svc.Validate(context.Background(), []byte(doc(tc.dir))); return err },
			"render":   func() error { _, err := e.svc.Render(context.Background(), []byte(doc(tc.dir))); return err },
			"submit":   func() error { _, err := e.svc.Submit(context.Background(), []byte(doc(tc.dir))); return err },
		} {
			err := call()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("%s %s: refused: %v", what, tc.dir, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%s %s: %v, want %q", what, tc.dir, err, tc.want)
			case err != nil && strings.Contains(err.Error(), "/path/to"):
				t.Errorf("%s %s: the error shows a host path: %v", what, tc.dir, err)
			}
		}
	}
	if _, err := e.svc.Submit(context.Background(), []byte(doc("escape"))); err == nil {
		t.Error("a link out of the root was queued")
	}
}

// A directory that is gone when the job starts fails the job with engine_models_dir; the
// engine is never started and the baseline server is not touched.
func TestEnvEngineModelsDirVanishes(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.add("gone", env1, 0, "--spans", "1")
	if err := os.RemoveAll(filepath.Join(e.fake, "fs", "path", "to", "models", "fam")); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	j := e.job("gone")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeEngineModelsDir)
	eq(t, "starts", e.engineCount("start"), 0)
	eq(t, "stops of the baseline server", e.read("stops"), "")
	if e.fileExists(e.marker) {
		t.Error("a step ran")
	}
	e.engineGone()
	e.assertBaseline()
}

// A server that cannot say its models is a note on the record, not a failure.
type noModels struct{ domain.ModelServer }

func (noModels) Models(context.Context) ([]string, error) { return nil, errors.New("no such route") }

func TestServedModelsFailureIsOnlyANote(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.svc, e.runner = service.New(e.cfg, service.Deps{Store: e.store, Machine: e.mach, GPU: e.gpu, Server: noModels{gufo.New(e.cfg.Policy.ServerBaseURL, "/health")},
		Notifier: e.note, Steps: steprun.Runner{}, Spans: results.Reader{}, Log: e.slog(), Recorder: e.rec})
	e.add("nomodels", env1, 0, "--spans", "1")
	e.add("llama", eng1, 0, "--spans", "1")
	e.runAll()
	for _, id := range []string{"nomodels", "llama"} {
		j := e.job(id)
		eq(t, id+" state", j.State, domain.JobDone)
		if len(j.Run.ServedModels) != 0 || !strings.Contains(j.Run.ServedModelsNote, "could not be read") {
			t.Errorf("%s: served %v, note %q", id, j.Run.ServedModels, j.Run.ServedModelsNote)
		}
	}
	e.engineGone()
	e.assertBaseline()
}

// The two engines run one after the other and with a Gufo job between them; each stops
// before the next server starts (no conflicts) and each job records its own engine.
func TestTwoEnginesInTurn(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.add("a-llama", eng1, 9, "--spans", "1")
	e.add("b-env", env1, 8, "--spans", "1")
	e.add("c-gufo", `{"image_tag":"0.35.0"}`, 7, "--spans", "1")
	e.add("d-llama", eng1, 6, "--spans", "1")
	e.add("e-env", env1, 5, "--spans", "1")
	e.runAll()
	for id, engine := range map[string]string{"a-llama": "llama-server", "b-env": "env-engine", "c-gufo": "", "d-llama": "llama-server", "e-env": "env-engine"} {
		j := e.job(id)
		eq(t, id+" state", j.State, domain.JobDone)
		eq(t, id+" engine", j.Run.Engine, engine)
	}
	eq(t, "starts", e.engineCount("start"), 4)
	eq(t, "stops", e.engineCount("stop"), 4)
	e.engineGone()
	e.assertBaseline()
}

// An env engine's unit that no job owns is stopped when the daemon starts, as the other
// engine's is.
func TestOrphanEnvEngineIsStoppedAtStartup(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.write("engine.active", envUnit)
	e.write("state", "inactive")
	e.run(func() bool { return !e.engineActive() && e.health() == 200 }, nil)
	eq(t, "stops", e.engineCount("stop"), 1)
	if !strings.Contains(e.logs.String(), "an engine unit that no job owns is running; stopping it") {
		t.Errorf("no log line for the orphan:\n%s", e.logs.String())
	}
	e.engineGone()
	e.assertBaseline()
}

// A failing step ends the env engine's job as failed, with the engine stopped and the
// baseline server restored, as for the other engine.
func TestEnvEngineStoppedWhenAStepFails(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.add("bad", env1, 5, "--spans", "1", "--exit", "3")
	e.runAll()
	eq(t, "state", e.job("bad").State, domain.JobFailed)
	eq(t, "stops", e.engineCount("stop"), 1)
	e.engineGone()
	e.assertBaseline()
	if e.health() != 200 {
		t.Errorf("the baseline server does not answer: %d", e.health())
	}
}

// The forbidden variable is refused at submit with a clear error.
func TestEnvEngineForbiddenVariableIsRefused(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(e.doc("f", `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_FETCH_URL":"http://example.invalid/x"}}`, 0, "fake")))
	if err == nil || !strings.Contains(err.Error(), "EXAMPLE_FETCH_URL is forbidden on this engine") {
		t.Errorf("error: %v", err)
	}
}

func (e *env) slog() *slog.Logger {
	return slog.New(slog.NewTextHandler(&lockedWriter{w: e.logs}, nil))
}
