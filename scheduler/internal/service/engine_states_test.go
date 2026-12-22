package service_test

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const (
	esEnvDoc   = `{"description":"env state","server":{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"4096","EXAMPLE_MODEL_FILE":"w/m.bin"},"memory_gib":8}}`
	esFlagsDoc = `{"description":"flags state","server":{"engine":"llama-server","image_tag":"t1","flags":{"--model":"fam/m.gguf","--ctx-size":"4096"}}}`
)

func (e *env) setEngineState(name, doc string) *service.EngineStateSetResult {
	e.t.Helper()
	res, err := e.svc.SetEngineState(context.Background(), name, []byte(doc))
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *env) verifyEngineState(name string) *service.EngineStateView {
	e.t.Helper()
	v, err := e.svc.VerifyEngineState(context.Background(), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

// stateJob is a job document whose server block names a state.
func (e *env) stateJob(id, server string) string {
	return e.doc(id, server, 0, "fake", "--spans", "1", "--sleep", "0.1")
}

func TestEngineStateVerify(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.setEngineState("env-a", esEnvDoc)
	v := e.verifyEngineState("env-a")
	if v.Verify == nil || !v.Verify.OK || len(v.Verify.Problems) != 0 {
		t.Fatalf("a state with its image and directory: %+v", v.Verify)
	}
	got, err := e.svc.GetEngineState(context.Background(), "env-a")
	if err != nil || got.Verify == nil || !got.Verify.OK || got.Image != envRef || !got.EngineConfigured {
		t.Fatalf("stored view: %+v %v", got, err)
	}

	// a missing image and a missing directory are both named
	e.setEngineState("env-b", strings.Replace(strings.Replace(esEnvDoc, `"v1"`, `"v9"`, 1), "fam/var", "fam/none", 1))
	v = e.verifyEngineState("env-b")
	text := ""
	if v.Verify != nil {
		text = strings.Join(v.Verify.Problems, "; ")
	}
	if v.Verify == nil || v.Verify.OK || !strings.Contains(text, "example-engine:v9 is not on the test machine") || !strings.Contains(text, "fam/none") {
		t.Fatalf("problems: %+v", v.Verify)
	}

	// a change clears the mark
	res := e.setEngineState("env-a", strings.Replace(esEnvDoc, "4096", "8192", 1))
	if res.Created || res.State.Verify != nil {
		t.Errorf("after a change: created %v, verify %+v", res.Created, res.State.Verify)
	}
	if _, err := e.svc.VerifyEngineState(context.Background(), "nope"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("verify of an unknown state: %v", err)
	}
}

func TestEngineStateSetRefusals(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	for name, doc := range map[string]string{
		"bad name":  `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"a"}}`,
		"gufo edit": `{"server":{"image_tag":"1"}}`,
	} {
		n := "ok"
		if name == "bad name" {
			n = "bad name!"
		}
		_, err := e.svc.SetEngineState(context.Background(), n, []byte(doc))
		if _, ok := service.IsValidation(err); !ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if list, _ := e.svc.ListEngineStates(context.Background(), 10, 0); list.Total != 0 {
		t.Errorf("a refused state was stored: %+v", list)
	}
}

// A job names a state and overrides one variable and the tag's memory: the record keeps the
// resolved settings, the state's name, its hash and the overrides; the engine runs with them;
// and a later change of the state does not touch the finished job.
func TestEngineStateJobResolvesAndKeepsRecord(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	st := e.setEngineState("env-a", esEnvDoc).State
	e.submit(e.stateJob("sj", `{"engine_state":"env-a","env":{"EXAMPLE_CTX":"16384","EXAMPLE_MODE":"fast"},"memory_gib":12}`))
	e.run(e.queueEmpty, nil)
	j := e.job("sj")
	eq(t, "state", j.State, domain.JobDone)
	sv := j.Spec.Server
	if sv.Engine != "env-engine" || sv.Env["EXAMPLE_CTX"] != "16384" || sv.Env["EXAMPLE_MODE"] != "fast" || sv.Env["EXAMPLE_MODEL_FILE"] != "w/m.bin" || sv.MemoryGiB != 12 || sv.ModelsDir != "fam/var" {
		t.Fatalf("resolved server: %+v", sv)
	}
	ref := j.Spec.EngineState
	if ref == nil || ref.Name != "env-a" || ref.Hash != st.Hash || !strings.Contains(string(ref.Overrides), "16384") {
		t.Fatalf("ref: %+v", ref)
	}
	starts := e.engineStarts()
	if len(starts) != 1 || !strings.Contains(strings.Join(starts[0], " "), "EXAMPLE_CTX=16384") {
		t.Fatalf("starts: %v", starts)
	}

	e.setEngineState("env-a", strings.Replace(esEnvDoc, "4096", "2048", 1))
	again := e.job("sj")
	if again.Spec.EngineState.Hash != st.Hash || again.Spec.Server.Env["EXAMPLE_CTX"] != "16384" {
		t.Errorf("a finished job changed with its state: %+v", again.Spec)
	}
	if now, _ := e.svc.GetEngineState(context.Background(), "env-a"); now.Hash == st.Hash {
		t.Error("the hash did not follow the change")
	}
}

func TestEngineStateJobRefusals(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.setEngineState("env-a", esEnvDoc)
	e.setEngineState("llama-a", esFlagsDoc)
	for server, want := range map[string]string{
		`{"engine_state":"missing"}`:                               "there is no engine state missing",
		`{"engine_state":"env-a","env":{"EXAMPLE_CTX":"1"}}`:       "1024",
		`{"engine_state":"env-a","env":{"EXAMPLE_FETCH_URL":"x"}}`: "EXAMPLE_FETCH_URL",
		`{"engine_state":"env-a","models_dir":"fam/none"}`:         "fam/none",
		`{"engine_state":"env-a","flags":{"--ctx-size":"1"}}`:      "takes env, not flags",
		`{"engine_state":"env-a","engine":"llama-server"}`:         "server.engine",
		`{"engine_state":"llama-a","flags":{"--parallel":"99"}}`:   "--parallel",
		`{"engine_state":"llama-a","volumes":{"~/x":"/y"}}`:        "volumes",
		`{"engine_state":"bad name"}`:                              "engine_state",
	} {
		_, err := e.svc.Validate(context.Background(), []byte(e.stateJob("x", server)))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", server, err, want)
		}
	}
	// a background job cannot use an engine
	bg := strings.Replace(e.stateJob("x", `{"engine_state":"env-a"}`), `"owner"`, `"lane":"background","owner"`, 1)
	if _, err := e.svc.Validate(context.Background(), []byte(bg)); err == nil {
		t.Error("a background job on a state is accepted")
	}
	// the state's engine is dropped from the configuration
	// on a copy of the policy: the state set above is still being verified in the background,
	// reading the old one
	pol := *e.cfg.Policy
	pol.Engines = maps.Clone(pol.Engines)
	delete(pol.Engines, "env-engine")
	e.cfg.Policy = &pol
	e.build()
	_, err := e.svc.Validate(context.Background(), []byte(e.stateJob("x", `{"engine_state":"env-a"}`)))
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("an engine that is gone: %v", err)
	}
	v, _ := e.svc.GetEngineState(context.Background(), "env-a")
	if v.EngineConfigured {
		t.Error("the view says the engine is configured")
	}
	if v = e.verifyEngineState("env-a"); v.Verify.OK || !strings.Contains(strings.Join(v.Verify.Problems, ";"), "not configured") {
		t.Errorf("verify: %+v", v.Verify)
	}
}

func TestEngineStateResolveAndPending(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.setEngineState("env-a", esEnvDoc)
	r, err := e.svc.ResolveEngineState(context.Background(), "env-a", []byte(`{"env":{"EXAMPLE_MODE":"slow"}}`))
	if err != nil || len(r.Problems) != 0 || r.Server == nil || r.Server.Env["EXAMPLE_MODE"] != "slow" || r.Render == nil || r.Render.Image != envRef {
		t.Fatalf("resolve: %+v %v", r, err)
	}
	if !strings.Contains(strings.Join(r.Render.Command, " "), "EXAMPLE_MODE=slow") {
		t.Errorf("command: %v", r.Render.Command)
	}
	r, _ = e.svc.ResolveEngineState(context.Background(), "env-a", []byte(`{"env":{"EXAMPLE_CTX":"1"}}`))
	if len(r.Problems) == 0 || r.Server != nil {
		t.Errorf("a bad override: %+v", r)
	}
	r, _ = e.svc.ResolveEngineState(context.Background(), "env-a", []byte(`{"image_tag":"v7"}`))
	if len(r.Problems) != 0 || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "v7") {
		t.Errorf("an absent image is a warning: %+v", r)
	}

	// a queued job counts against the state; removing the state leaves the job as it is
	e.submit(e.stateJob("queued", `{"engine_state":"env-a"}`))
	v, _ := e.svc.GetEngineState(context.Background(), "env-a")
	if v.PendingJobs != 1 {
		t.Errorf("pending jobs: %d", v.PendingJobs)
	}
	if err := e.svc.RemoveEngineState(context.Background(), "env-a"); err != nil {
		t.Fatal(err)
	}
	if j := e.job("queued"); j.State != domain.JobPending || j.Spec.EngineState.Name != "env-a" || j.Spec.Server.Engine != "env-engine" {
		t.Errorf("queued job: %+v", j.Spec)
	}
	if err := e.svc.RemoveEngineState(context.Background(), "env-a"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("second remove: %v", err)
	}
}
