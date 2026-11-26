package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"nexus/internal/domain"
	gpufake "nexus/internal/infra/gpu/fake"
	"nexus/internal/infra/httpapi"
	"nexus/internal/infra/machine"
	"nexus/internal/infra/sqlite"
	"nexus/internal/service"
	"nexus/internal/testkit"
)

// slowBound is how long a request may take while another request waits on a slow machine
// call. The slow call is held for slowCall, so a request that waits for it is far over.
const (
	slowBound = time.Second
	slowCall  = 5 * time.Second
)

// gate stands for a machine call that takes slowCall: the call announces itself on entered,
// then waits until the test releases it (or slowCall has passed, so a test never hangs).
type gate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGate() *gate {
	g := &gate{entered: make(chan struct{}, 8), release: make(chan struct{})}
	time.AfterFunc(slowCall, g.open)
	return g
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

func (g *gate) wait() {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.release
}

// slowMachine is the fake machine whose directory check is held at a gate.
type slowMachine struct {
	domain.Machine
	dirs *gate
}

func (m slowMachine) CheckDirs(ctx context.Context, root string, rels []string) ([]domain.DirCheck, error) {
	m.dirs.wait()
	return m.Machine.CheckDirs(ctx, root, rels)
}

// slowGPU is the fake GPU device whose description (the helper) is held at a gate.
type slowGPU struct {
	domain.GPUClocker
	describe *gate
}

func (g slowGPU) Describe(ctx context.Context) (domain.GPUDevice, error) {
	g.describe.wait()
	return g.GPUClocker.Describe(ctx)
}

// slowServer is a model server whose engine health answer is held at a gate.
type slowServer struct{ health *gate }

func (s slowServer) Healthy(context.Context) bool { return true }
func (s slowServer) HealthyAt(context.Context, string) bool {
	s.health.wait()
	return true
}
func (s slowServer) Models(context.Context) ([]string, error) { return nil, nil }
func (s slowServer) Props(context.Context) (domain.Props, error) {
	return domain.Props{}, nil
}

type slowRig struct {
	srv   *httptest.Server
	store domain.Store
	dir   string
	dirs  *gate
	gpu   *gate
	hlth  *gate
}

func newSlowRig(t *testing.T) *slowRig {
	t.Helper()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "fs", "path", "to", "models", "fam", "var", "tokenizer"), 0o700); err != nil {
		t.Fatal(err)
	}
	fake, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	gpuDir := filepath.Join(dir, "gpu")
	if err := gpufake.Set(gpuDir, "auto", []domain.GPUDomain{{Name: "fclk", MHz: []int{400, 1000, 1600}}}); err != nil {
		t.Fatal(err)
	}
	r := &slowRig{store: store, dir: dir, dirs: newGate(), gpu: newGate(), hlth: newGate()}
	pol := testkit.Policy(1)
	pol.GPUClocks = true
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: pol, BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: store, Machine: slowMachine{Machine: fake, dirs: r.dirs},
		GPU: slowGPU{GPUClocker: gpufake.New(gpuDir), describe: r.gpu}, Server: slowServer{health: r.hlth}, Log: log})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	r.srv = httptest.NewServer(httpapi.WithMiddleware(mux, log))
	t.Cleanup(func() {
		r.dirs.open()
		r.gpu.open()
		r.hlth.open()
		r.srv.Close()
		_ = store.Close()
	})
	return r
}

func (r *slowRig) do(method, path, body string) (int, time.Duration, error) {
	start := time.Now()
	req, _ := http.NewRequest(method, r.srv.URL+path, bytes.NewReader([]byte(body)))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, time.Since(start), err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, time.Since(start), nil
}

func (r *slowRig) mustDo(t *testing.T, method, path, body string, want int) time.Duration {
	t.Helper()
	code, d, err := r.do(method, path, body)
	if err != nil || code != want {
		t.Fatalf("%s %s: %d %v", method, path, code, err)
	}
	return d
}

func plainJob(id string) string {
	return fmt.Sprintf(`{"id":%q,"owner":"research","server":{"flags":{"--cache-ram-bytes":"17179869184"}},"steps":[{"tool":"fake","args":["exp1"]}]}`, id)
}

func dirJob(id string) string {
	return fmt.Sprintf(`{"id":%q,"owner":"research","server":{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"4096"}},"steps":[{"tool":"fake","args":["exp1"]}]}`, id)
}

func gpuJob(id string) string {
	return fmt.Sprintf(`{"id":%q,"owner":"research","server":{"flags":{"--cache-ram-bytes":"17179869184"}},"steps":[{"tool":"fake","args":["exp1"],"gpu_clocks":{"fclk":1600}}]}`, id)
}

// While one request waits on a slow machine call (the directory check of an engine's
// mount, the GPU helper), the status and a submit that needs no such call answer at once.
func TestSlowMachineCallDoesNotDelayOtherRequests(t *testing.T) {
	cases := []struct {
		name string
		doc  func(string) string
		g    func(*slowRig) *gate
	}{
		{"directory check", dirJob, func(r *slowRig) *gate { return r.dirs }},
		{"gpu helper", gpuJob, func(r *slowRig) *gate { return r.gpu }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newSlowRig(t)
			g := c.g(r)
			for _, other := range []*gate{r.dirs, r.gpu, r.hlth} {
				if other != g {
					other.open() // only the call under test is slow
				}
			}
			done := make(chan time.Duration, 1)
			go func() { done <- r.mustDo(t, "POST", "/v1/jobs", c.doc("slow-"+c.name[:3]), 201) }()
			select {
			case <-g.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("the slow add did not reach the machine call")
			}
			queue := r.mustDo(t, "GET", "/v1/queue", "", 200)
			add := r.mustDo(t, "POST", "/v1/jobs", plainJob("plain-"+c.name[:3]), 201)
			t.Logf("while the %s is held: GET /v1/queue %v, a plain add %v", c.name, queue, add)
			if queue > slowBound {
				t.Errorf("GET /v1/queue took %v while a %s was slow", queue, c.name)
			}
			if add > slowBound {
				t.Errorf("an add took %v while a %s was slow", add, c.name)
			}
			g.open()
			if d := <-done; d < 0 {
				t.Fatal("unreachable")
			}
		})
	}
}

// The engine's health is asked of the server at most every few seconds, and a question that
// is slow does not make the next status wait for it.
func TestSlowEngineHealthDoesNotDelayStatus(t *testing.T) {
	r := newSlowRig(t)
	r.dirs.open()
	r.gpu.open()
	r.mustDo(t, "POST", "/v1/jobs", dirJob("eng"), 201)
	ms, _ := json.Marshal(domain.MachineState{EngineUnit: "nexus-env-engine", EngineJob: "eng"})
	if err := r.store.SetSetting(context.Background(), "machine", string(ms)); err != nil {
		t.Fatal(err)
	}
	first := make(chan time.Duration, 1)
	go func() { first <- r.mustDo(t, "GET", "/v1/queue", "", 200) }()
	select {
	case <-r.hlth.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the status did not ask the engine's health")
	}
	queue := r.mustDo(t, "GET", "/v1/queue", "", 200)
	add := r.mustDo(t, "POST", "/v1/jobs", plainJob("plain-hlth"), 201)
	t.Logf("while the engine's health answer is held: GET /v1/queue %v, a plain add %v", queue, add)
	if queue > slowBound || add > slowBound {
		t.Errorf("GET /v1/queue %v and an add %v while the engine's health was slow", queue, add)
	}
	r.hlth.open()
	<-first
}
