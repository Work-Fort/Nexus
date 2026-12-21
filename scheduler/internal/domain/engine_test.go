package domain_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func engineJob(server string) []byte {
	return []byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"server":` + server + `}`)
}

const engineExample = `{"engine":"llama-server","image_tag":"12d47ba-r2","flags":{"--model":"inkling-2-mini/Inkling-2-Mini-Q4_K_M.gguf","--ctx-size":"131072","-md":"inkling-2-mini/draft-Q8_0.gguf","--parallel":"4","--flash-attn":"on","--alias":"inkling-2-mini"},"memory_gib":100}`

func TestEngineJobValidation(t *testing.T) {
	p := testkit.Policy(8080)
	noEngine := testkit.Policy(8080)
	noEngine.Engines = nil
	flags := func(f string) string {
		return `{"engine":"llama-server","image_tag":"t1","flags":` + f + `}`
	}
	tests := []struct {
		name    string
		policy  *domain.Policy
		server  string
		wantErr string // "" accepted
	}{
		{"the example", p, engineExample, ""},
		{"only a tag", p, `{"engine":"llama-server","image_tag":"t1"}`, ""},
		{"a parallel in range", p, flags(`{"--parallel":"8","-np":1}`), ""},
		{"the draft model and the new flags", p, flags(`{"--draft-model":"a/d.gguf","--spec-draft-n-max":"4","--cache-ram":"0","--load-mode":"mmap","--slots":true,"--metrics":true}`), ""},
		{"a parallel above the range", p, flags(`{"--parallel":"9"}`), "--parallel is 9; this daemon allows 1 to 8"},
		{"a parallel of 0", p, flags(`{"-np":0}`), "-np is 0; this daemon allows 1 to 8"},
		{"a parallel that is not an integer", p, flags(`{"--parallel":"2.5"}`), "takes an integer from 1 to 8"},
		{"a parallel that is a word", p, flags(`{"--parallel":"many"}`), "takes an integer from 1 to 8"},
		{"a bare parallel", p, flags(`{"--parallel":true}`), "takes an integer from 1 to 8"},
		{"a negative parallel", p, flags(`{"--parallel":-1}`), "takes an integer from 1 to 8"},
		{"the draft model path is relative", p, flags(`{"--draft-model":"/etc/x"}`), "relative to the models root"},
		{"a bare flag", p, flags(`{"--jinja":true}`), ""},
		{"an integer value", p, flags(`{"--ctx-size":4096,"--temp":-1}`), ""},
		{"not configured", noEngine, engineExample, "engine llama-server is not configured"},
		{"an unknown engine", p, `{"engine":"other","image_tag":"t1"}`, "server.engine"},
		{"a missing tag", p, `{"engine":"llama-server"}`, "server.image_tag: required"},
		{"a tag that is a path", p, `{"engine":"llama-server","image_tag":"a/b"}`, "server.image_tag"},
		{"a tag with a space", p, `{"engine":"llama-server","image_tag":"a b"}`, "server.image_tag"},
		{"a flag not on the allowlist", p, flags(`{"--rope-scale":"2"}`), "not an allowed flag"},
		{"--host", p, flags(`{"--host":"0.0.0.0"}`), "may not be set"},
		{"--port", p, flags(`{"--port":"9"}`), "may not be set"},
		{"--api-key-file", p, flags(`{"--api-key-file":"k"}`), "may not be set"},
		{"--log-file", p, flags(`{"--log-file":"x"}`), "may not be set"},
		{"--path", p, flags(`{"--path":"x"}`), "may not be set"},
		{"--slot-save-path", p, flags(`{"--slot-save-path":"x"}`), "may not be set"},
		{"--mmproj-url", p, flags(`{"--mmproj-url":"http://x"}`), "may not be set"},
		{"--hf-repo", p, flags(`{"--hf-repo":"a/b"}`), "may not be set"},
		{"-hf", p, flags(`{"-hf":"a/b"}`), "may not be set"},
		{"-hfr", p, flags(`{"-hfr":"a/b"}`), "may not be set"},
		{"a flag that is not a flag", p, flags(`{"model":"a"}`), "bad flag name"},
		{"a flag with an equals sign", p, flags(`{"--model=/etc/passwd":"a"}`), "bad flag name"},
		{"null removes nothing here", p, flags(`{"--ctx-size":null}`), "bad value"},
		{"a value that looks like a flag", p, flags(`{"--alias":"-md"}`), "may not look like a flag"},
		{"a value with a space", p, flags(`{"--alias":"a b"}`), "bad value"},
		{"an absolute model path", p, flags(`{"--model":"/etc/passwd"}`), "relative to the models root"},
		{"a model path with ..", p, flags(`{"--model":"../x.gguf"}`), "relative to the models root"},
		{"a model path with .. inside", p, flags(`{"-m":"a/../b.gguf"}`), "relative to the models root"},
		{"a model path with an empty segment", p, flags(`{"-m":"a//b.gguf"}`), "relative to the models root"},
		{"a model path that starts with ./", p, flags(`{"-m":"./a.gguf"}`), "relative to the models root"},
		{"a model path with a trailing slash", p, flags(`{"-m":"a/b/"}`), "relative to the models root"},
		{"an empty model path", p, flags(`{"-m":""}`), "use true for a flag without a value"},
		{"a model path that starts with a dash", p, flags(`{"-m":"-x.gguf"}`), "may not look like a flag"},
		{"a bare model flag", p, flags(`{"-m":true}`), "relative to the models root"},
		{"a draft model with a bad path", p, flags(`{"-md":"/x"}`), "relative to the models root"},
		{"volumes", p, `{"engine":"llama-server","image_tag":"t1","volumes":{"~/.local/share/gufo/x":"/x"}}`, "server.volumes: not for engine"},
		{"service", p, `{"engine":"llama-server","image_tag":"t1","service":{"MemoryMax":"8G"}}`, "server.service: not for engine"},
		{"environment", p, `{"engine":"llama-server","image_tag":"t1","environment":{"OMP_NUM_THREADS":"4"}}`, "server.environment: not for engine"},
		{"companions", p, `{"engine":"llama-server","image_tag":"t1","companions":{"side-lock.service":"stop"}}`, "server.companions: not for engine"},
		{"an unknown field", p, `{"engine":"llama-server","image_tag":"t1","privileged":true}`, "takes engine, image_tag"},
		{"image_name from a job", p, `{"engine":"llama-server","image_tag":"t1","image_name":"x/y"}`, "image_name is set by the daemon"},
		{"memory 1", p, `{"engine":"llama-server","image_tag":"t1","memory_gib":1}`, ""},
		{"memory 1024", p, `{"engine":"llama-server","image_tag":"t1","memory_gib":1024}`, ""},
		{"memory 0", p, `{"engine":"llama-server","image_tag":"t1","memory_gib":0}`, "memory_gib"},
		{"memory 1025", p, `{"engine":"llama-server","image_tag":"t1","memory_gib":1025}`, "memory_gib"},
		{"memory as text", p, `{"engine":"llama-server","image_tag":"t1","memory_gib":"8"}`, "memory_gib"},
		{"memory without an engine", p, `{"image_tag":"0.35.0","memory_gib":8}`, "only for a job with an engine"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job, err := domain.ParseJob(engineJob(tc.server), tc.policy)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if job.Server.Engine != domain.EngineLlamaServer || job.Server.ImageName != "localhost/llamacpp-test" {
					t.Errorf("spec: %+v", job.Server)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v, want one that holds %q", err, tc.wantErr)
			}
		})
	}
}

func TestEngineSpecRoundTripAndKey(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob(engineJob(engineExample), p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	var back domain.JobSpec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("the stored form is not read back: %v\n%s", err, b)
	}
	if back.Server.Key() != job.Server.Key() || !reflect.DeepEqual(back.Server, job.Server) {
		t.Errorf("round trip changed the spec:\n%+v\n%+v", job.Server, back.Server)
	}
	other, err := domain.ParseJob(engineJob(strings.Replace(engineExample, "12d47ba-r2", "12d47ba-r3", 1)), p)
	if err != nil {
		t.Fatal(err)
	}
	gufo, err := domain.ParseJob(engineJob(`{"image_tag":"0.35.0"}`), p)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{job.Server.Key(): true, other.Server.Key(): true, gufo.Server.Key(): true, domain.ServerSpec{Stopped: true}.Key(): true}
	if len(keys) != 4 {
		t.Error("the server keys do not tell the configurations apart")
	}
}

func TestBuildEngineArgv(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob(engineJob(engineExample), p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := domain.BuildEngineArgv(p.Engine(domain.EngineLlamaServer), job.Server, "job1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"podman", "run", "--rm", "--name", "nexus-engine-job1", "--label", "nexus.engine=llama-server", "--label", "nexus.job=job1",
		"--device", "/dev/kfd", "--device", "/dev/dri/renderD128",
		"--group-add", "keep-groups", "--ulimit", "memlock=-1:-1", "--tmpfs", "/root/.cache", "--tmpfs", "/tmp", "--init",
		"--oom-score-adj", "500", "--memory", "100g", "--memory-swap", "100g", "-v", "/path/to/models:/models:ro", "-p", "127.0.0.1:8080:8080",
		"localhost/llamacpp-test:12d47ba-r2",
		"llama-server", "--host", "0.0.0.0", "--port", "8080", "--no-webui",
		"--alias", "inkling-2-mini", "--ctx-size", "131072", "--flash-attn", "on", "--model", "/models/inkling-2-mini/Inkling-2-Mini-Q4_K_M.gguf",
		"--parallel", "4", "-md", "/models/inkling-2-mini/draft-Q8_0.gguf"}
	// the flags come sorted by name: "--" sorts before "-m"
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv:\n got %q\nwant %q", got, want)
	}
	if got := domain.EngineCommand(p.Engine(domain.EngineLlamaServer), job.Server); !reflect.DeepEqual(got, want[len(want)-len(got):]) || got[0] != "llama-server" {
		t.Errorf("the command: %q", got)
	}
	// without memory and flags, with a bare flag
	min, _ := domain.ParseJob(engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--jinja":true}}`), p)
	got, err = domain.BuildEngineArgv(p.Engine(domain.EngineLlamaServer), min.Server, "job1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(got, " "), "--memory") || !strings.Contains(strings.Join(got, " "), "--oom-score-adj 500") || strings.Join(got[len(got)-7:], " ") != "llama-server --host 0.0.0.0 --port 8080 --no-webui --jinja" {
		t.Errorf("argv: %q", got)
	}
	// ExtraRunArgs overrides for --oom-score-adj and --memory-swap are not duplicated.
	ovSet := *p.Engine(domain.EngineLlamaServer)
	ovSet.ExtraRunArgs = append(append([]string{}, ovSet.ExtraRunArgs...), "--oom-score-adj=250", "--memory-swap", "120g")
	ovGot, err := domain.BuildEngineArgv(&ovSet, job.Server, "job1")
	if err != nil {
		t.Fatal(err)
	}
	ovJoined := strings.Join(ovGot, " ")
	if strings.Contains(ovJoined, "--oom-score-adj 500") || strings.Contains(ovJoined, "--memory-swap 100g") {
		t.Errorf("override duplicated default flags: %q", ovGot)
	}
	if !strings.Contains(ovJoined, "--oom-score-adj=250") || !strings.Contains(ovJoined, "--memory-swap 120g") {
		t.Errorf("override missing custom flags: %q", ovGot)
	}
	// not an engine spec
	if _, err := domain.BuildEngineArgv(p.Engine(domain.EngineLlamaServer), domain.ServerSpec{Baseline: true}, "job1"); err == nil {
		t.Error("a baseline spec built an engine command line")
	}
}

func TestEngineSettingsValidate(t *testing.T) {
	good := testkit.Engine()
	if err := good.Validate(); err != nil {
		t.Fatalf("the test settings: %v", err)
	}
	tests := []struct {
		name string
		edit func(e *domain.EngineSettings)
		want string
	}{
		{"a unit with a space", func(e *domain.EngineSettings) { e.Unit = "a b" }, "unit"},
		{"an image with a tag", func(e *domain.EngineSettings) { e.ImageName = "localhost/x:tag" }, "image_name"},
		{"a relative models root", func(e *domain.EngineSettings) { e.ModelsRootHost = "models" }, "models_root_host"},
		{"a models root with a colon", func(e *domain.EngineSettings) { e.ModelsRootHost = "/a:b" }, "models_root_host"},
		{"a port of 0", func(e *domain.EngineSettings) { e.ContainerPort = 0 }, "container_port"},
		{"a health path without a slash", func(e *domain.EngineSettings) { e.HealthPath = "health" }, "health_path"},
		{"no publish", func(e *domain.EngineSettings) { e.Publish = nil }, "publish"},
		{"a forbidden flag allowed", func(e *domain.EngineSettings) { e.AllowedFlags = append(e.AllowedFlags, "--host") }, "may never be allowed"},
		{"a hugging face flag allowed", func(e *domain.EngineSettings) { e.AllowedFlags = append(e.AllowedFlags, "--hf-repo") }, "may never be allowed"},
		{"a range for a flag that is not allowed", func(e *domain.EngineSettings) { e.FlagRanges = map[string][2]int{"--vocoder": {1, 2}} }, "flag_ranges"},
		{"a range for a model flag", func(e *domain.EngineSettings) { e.FlagRanges = map[string][2]int{"--model": {1, 2}} }, "flag_ranges"},
		{"a range upside down", func(e *domain.EngineSettings) { e.FlagRanges = map[string][2]int{"--parallel": {8, 1}} }, "low above its high"},
		{"a model flag that is not allowed", func(e *domain.EngineSettings) { e.ModelFlags = append(e.ModelFlags, "--vocoder") }, "not in allowed_flags"},
	}
	for _, tc := range tests {
		e := testkit.Engine()
		tc.edit(e)
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	if (&domain.EngineSettings{Unit: "x"}).UnitName() != "x.service" || (&domain.EngineSettings{Unit: "x.service"}).UnitName() != "x.service" {
		t.Error("the unit name is not completed with .service")
	}
}

func TestModelRelPaths(t *testing.T) {
	for s, ok := range map[string]bool{
		"a.gguf": true, "m/Model-Q4_K_M.gguf": true, "a/b/c.gguf": true, "m+x/a.gguf": true,
		"": false, "/a": false, "../a": false, "a/..": false, "a/../b": false, "a//b": false, "./a": false, "a/.": false,
		"a/": false, "a b": false, "-a": false, ".hidden": false, "a/.hidden": false, "a\nb": false, "a;b": false, "~/a": false,
	} {
		if got := domain.ValidModelRel(s); got != ok {
			t.Errorf("%q: %v, want %v", s, got, ok)
		}
	}
}

func TestStatesTakeNoEngine(t *testing.T) {
	_, _, err := domain.ParseStateDoc([]byte(`{"description":"d","server":`+engineExample+`}`), testkit.Policy(8080))
	if err == nil || !strings.Contains(err.Error(), "use the engine-state command (nexus engine-state set NAME FILE)") {
		t.Errorf("a state with an engine: %v", err)
	}
}

func TestEngineJobIsMainLaneOnly(t *testing.T) {
	_, err := domain.ParseJob([]byte(`{"owner":"o","lane":"background","steps":[{"tool":"fetch","args":["exp1"]}],"server":`+engineExample+`}`), testkit.Policy(8080))
	if err == nil {
		t.Error("a background job asked for an engine")
	}
}

func TestEngineHostNetworkAndTCPHealth(t *testing.T) {
	t.Run("network host without publish", func(t *testing.T) {
		e := testkit.Engine()
		e.Network = "host"
		e.Publish = nil
		if err := e.Validate(); err != nil {
			t.Fatalf("expected valid host network engine: %v", err)
		}
		if !e.UsesHostNetwork() {
			t.Fatal("expected UsesHostNetwork() == true")
		}
		argv, err := domain.BuildEngineArgv(e, domain.ServerSpec{Engine: e.Name, ImageTag: "v1"}, "job-1")
		if err != nil {
			t.Fatalf("BuildEngineArgv: %v", err)
		}
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "--network host") {
			t.Fatalf("expected --network host in argv: %v", argv)
		}
		if slices.Contains(argv, "-p") {
			t.Fatalf("expected no -p flag in host network argv: %v", argv)
		}
	})

	t.Run("extra_run_args --network=host and --network host", func(t *testing.T) {
		for _, args := range [][]string{
			{"--network=host"},
			{"--network", "host"},
			{"--net=host"},
			{"--net", "host"},
		} {
			e := testkit.Engine()
			e.ExtraRunArgs = args
			e.Publish = nil
			if err := e.Validate(); err != nil {
				t.Fatalf("%v: Validate failed: %v", args, err)
			}
			argv, err := domain.BuildEngineArgv(e, domain.ServerSpec{Engine: e.Name, ImageTag: "v1"}, "job-2")
			if err != nil {
				t.Fatalf("%v: BuildEngineArgv failed: %v", args, err)
			}
			if slices.Contains(argv, "-p") {
				t.Fatalf("%v: expected no -p flag in argv: %v", args, argv)
			}
		}
	})

	t.Run("host network rejects non-empty publish", func(t *testing.T) {
		e := testkit.Engine()
		e.Network = "host"
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "publish") {
			t.Fatalf("expected publish error on host network, got %v", err)
		}
	})

	t.Run("health_check tcp on ordinary engine", func(t *testing.T) {
		e := testkit.Engine()
		e.HealthCheck = domain.HealthCheckTCP
		e.HealthPath = ""
		e.HealthPort = 50052
		if err := e.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if !e.UsesTCPHealth() || e.EffectiveHealthPort() != 50052 {
			t.Fatalf("UsesTCPHealth=%v port=%d", e.UsesTCPHealth(), e.EffectiveHealthPort())
		}

		e.HealthPath = "/health"
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "health_path") {
			t.Fatalf("expected health_path error with health_check tcp, got %v", err)
		}
	})
}

func TestBuildEngineArgvCap(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob(engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--jinja":true}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	set := p.Engine(domain.EngineLlamaServer)
	got, err := domain.BuildEngineArgvCap(set, job.Server, "job1", "", 12)
	if err != nil {
		t.Fatal(err)
	}
	if j := strings.Join(got, " "); !strings.Contains(j, "--memory 12g --memory-swap 12g") {
		t.Errorf("cap argv: %q", got)
	}
	got, _ = domain.BuildEngineArgvCap(set, job.Server, "job1", "", 1.5)
	if j := strings.Join(got, " "); !strings.Contains(j, "--memory 1536m --memory-swap 1536m") {
		t.Errorf("fractional cap argv: %q", got)
	}
	// the rank engine's container (an RPC worker) is built the same way
	ov := *set
	ov.ExtraRunArgs = append(append([]string{}, ov.ExtraRunArgs...), "--memory-swap", "30g")
	got, _ = domain.BuildEngineArgvCap(&ov, job.Server, "job1", "", 12)
	if j := strings.Join(got, " "); !strings.Contains(j, "--memory 12g") || strings.Contains(j, "--memory-swap 12g") {
		t.Errorf("swap override: %q", got)
	}
}
