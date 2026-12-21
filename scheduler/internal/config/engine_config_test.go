package config

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const engineDoc = `engines:
  llama_server:
    models_root_host: /path/to/models
    image_name: localhost/llamacpp-image
    publish: ["127.0.0.1:8080:8080"]
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
`

// engines: absent by default (the engine is off); a block gets its defaults.
func TestEngineDefaultsToOff(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\n")
	if len(c.Engines) != 0 || c.Policy().Engine(domain.EngineLlamaServer) != nil || len(domain.DescribeFormat(c.Policy()).Engines) != 0 {
		t.Error("an engine is configured by default")
	}
	if err := yieldCfg(nil, 3).Validate("config.yaml"); err != nil {
		t.Errorf("a config without engines: %v", err)
	}
}

func TestEngineBlockIsRead(t *testing.T) {
	c := load(t, engineDoc)
	e := c.Policy().Engine(domain.EngineLlamaServer)
	if e == nil {
		t.Fatal("the engine is not in the policy")
	}
	if e.Unit != "nexus-llama-server" || e.UnitName() != "nexus-llama-server.service" || e.ContainerModels != "/models" ||
		e.ContainerPort != 8080 || e.HealthPath != "/health" || e.HealthTimeout != 20*time.Minute || e.ModelsRootHost != "/path/to/models" {
		t.Errorf("defaults: %+v", e)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("validate: %v", err)
	}
	if info := domain.DescribeFormat(c.Policy()).Engines; len(info) != 1 || info[0].Name != "llama-server" || info[0].ImageName != "localhost/llamacpp-image" {
		t.Errorf("format: %+v", info)
	}
}

func TestEngineModelsRootExpandsHome(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	c := load(t, strings.Replace(engineDoc, "/path/to/models", "~/models", 1))
	if got := c.Policy().Engine(domain.EngineLlamaServer).ModelsRootHost; got != "/home/someone/models" {
		t.Errorf("models root: %q", got)
	}
}

func TestEngineValidation(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"a forbidden flag":         {`["--model", "--ctx-size"]`, `["--model", "--host"]`, "may never be allowed"},
		"a model flag not allowed": {`model_flags: ["--model"]`, `model_flags: ["--other"]`, "not in allowed_flags"},
		"a relative models root":   {"/path/to/models", "models", "models_root_host"},
		"no publish":               {`publish: ["127.0.0.1:8080:8080"]`, `publish: []`, "publish"},
		"the baseline's service":   {"    image_name", "    unit: gufo.service\n    image_name", "unit of its own"},
		"a bad image":              {"localhost/llamacpp-image", "localhost/x:tag", "image_name"},
		"health timeout 0":         {"    image_name", "    health_timeout_min: 0\n    image_name", "health_timeout_min"},
		"health timeout 121":       {"    image_name", "    health_timeout_min: 121\n    image_name", "1 to 120"},
		"a range of one number":    {"    image_name", "    flag_ranges: {\"--parallel\": [1]}\n    image_name", "takes [low, high]"},
		"rpc without peers":        {`["--model", "--ctx-size"]`, `["--model", "--rpc"]`, "may never be allowed"},
		"a bad rpc peer":           {"    image_name", "    allowed_rpc_peers: [\"192.0.2.2\"]\n    image_name", "allowed_rpc_peers"},
		"a duplicate rpc peer":     {"    image_name", "    allowed_rpc_peers: [\"192.0.2.2:50052\", \"192.0.2.2:50052\"]\n    image_name", "listed twice"},
		"a range for an unallowed": {"    image_name", "    flag_ranges: {\"--vocoder\": [1, 2]}\n    image_name", "flag_ranges"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, strings.Replace(engineDoc, tc.from, tc.to, 1))
			cfg := yieldCfg(nil, 3)
			cfg.Machine.Service = "gufo.service"
			cfg.Engines = c.Engines
			if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The example in the starter file, with its comment marks taken off, loads and is valid.
func TestEngineExampleInStarterIsValid(t *testing.T) {
	var out []string
	in := false
	for _, l := range strings.Split(string(Starter), "\n") {
		l = strings.TrimPrefix(l, "  ") // the starter's keys are under scheduler:
		if l == "# engines:" {
			in = true
		}
		if in && strings.HasPrefix(l, "#") && strings.HasPrefix(l, "#  ") || in && l == "# engines:" {
			out = append(out, strings.TrimPrefix(l, "# "))
			continue
		}
		in = false
	}
	if len(out) < 10 {
		t.Fatalf("the example block was not found in the starter file: %q", out)
	}
	c := load(t, strings.Join(out, "\n")+"\n")
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("the example: %v", err)
	}
	e := c.Policy().Engine(domain.EngineLlamaServer)
	if e.HealthTimeout != 30*time.Minute || e.FlagRanges["--parallel"] != [2]int{1, 8} || e.FlagRanges["-np"] != [2]int{1, 8} {
		t.Errorf("the example's timeout and ranges: %v %v", e.HealthTimeout, e.FlagRanges)
	}
	for _, want := range []string{"--draft-model", "--spec-draft-n-max", "--cache-ram", "--load-mode", "--metrics", "--slots"} {
		if !slices.Contains(e.AllowedFlags, want) {
			t.Errorf("the example does not allow %s", want)
		}
	}
	if !slices.Contains(e.ModelFlags, "--draft-model") {
		t.Error("--draft-model is not a model flag in the example")
	}
	for _, f := range c.Engines["llama_server"].AllowedFlags {
		if domain.ForbiddenEngineFlag(f) {
			t.Errorf("the example allows %s", f)
		}
	}
	if strings.Contains(string(Starter), "kazw") {
		t.Error("a name of a person in the starter")
	}
}

// A daemon with both roles gets an info line naming the rule; one with a single role does not.
func TestBothRolesInfo(t *testing.T) {
	head := "  llama_rpc:\n    unit: u\n    image_name: localhost/x\n    models_root_host: /m\n    worker: {peer: other, engine: rpc-worker, port: 50052}\n"
	worker := "  rpc_worker:\n    role: worker\n    unit: w\n    image_name: localhost/x\n    models_root_host: /m\n    container_port: 50052\n    publish: [\"10.0.0.1:50052:50052\"]\n"
	peers := "peers:\n  accept_workers_from: [10.0.0.2]\n  list:\n    - {name: other, url: \"http://10.0.0.2:8377\", link: 10.0.0.2}\n"
	both := load(t, "engines:\n"+head+worker+peers+"tools:\n  t: {argv: [python3]}\n")
	if w := both.BothRolesInfo(); len(w) != 1 || !strings.Contains(w[0], "machine.name") {
		t.Errorf("both roles: %v", w)
	}
	for name, doc := range map[string]string{
		"head only":       "engines:\n" + head + peers + "tools:\n  t: {argv: [python3]}\n",
		"peripheral only": "engines:\n" + worker + "peers:\n  accept_workers_from: [10.0.0.2]\ntools:\n  t: {argv: [python3]}\n",
	} {
		if w := load(t, doc).BothRolesInfo(); len(w) != 0 {
			t.Errorf("%s: %v", name, w)
		}
	}
}

func TestHostNetworkAndTCPHealthConfig(t *testing.T) {
	yamlDoc := `engines:
  rdma_vllm:
    models_root_host: /models
    image_name: localhost/vllm
    container_port: 8000
    network: host
    publish: []
    devices: ["/dev/infiniband"]
  rpc_tp2:
    models_root_host: /models
    image_name: localhost/rpc
    container_port: 50052
    extra_run_args: ["--network=host"]
    publish: []
    health_path: ""
`
	c := load(t, yamlDoc)
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Fatalf("YAML validate failed: %v", err)
	}
	vllm := c.Policy().Engine("rdma-vllm")
	if vllm == nil || !vllm.UsesHostNetwork() || vllm.HealthPath != "/health" || vllm.UsesTCPHealth() {
		t.Fatalf("unexpected rdma-vllm settings: %+v", vllm)
	}
	rpc := c.Policy().Engine("rpc-tp2")
	if rpc == nil || !rpc.UsesHostNetwork() || rpc.HealthPath != "" || !rpc.UsesTCPHealth() {
		t.Fatalf("unexpected rpc-tp2 settings: %+v", rpc)
	}

	// Verify ParseEngineJSON handles PUT /v1/config/engines payloads consistently.
	for _, raw := range []string{
		`{"image_name":"localhost/vllm","models_root_host":"/models","container_port":8000,"network":"host","publish":[]}`,
		`{"image_name":"localhost/vllm","models_root_host":"/models","container_port":8000,"extra_run_args":["--network=host"],"publish":[]}`,
		`{"image_name":"localhost/rpc","models_root_host":"/models","container_port":50052,"network":"host","publish":[],"health_path":""}`,
		`{"image_name":"localhost/rpc","models_root_host":"/models","container_port":50052,"network":"host","health_check":"tcp"}`,
	} {
		e, err := ParseEngineJSON("eng", []byte(raw))
		if err != nil {
			t.Fatalf("ParseEngineJSON(%s): %v", raw, err)
		}
		if err := e.Settings().Validate(); err != nil {
			t.Fatalf("Settings.Validate(%s): %v", raw, err)
		}
	}
}

func TestEngineAllowedRPCPeersAccepted(t *testing.T) {
	c := load(t, strings.Replace(engineDoc, "    image_name", "    allowed_rpc_peers: [\"192.0.2.2:50052\", \"[::1]:50052\"]\n    image_name", 1))
	cfg := yieldCfg(nil, 3)
	cfg.Machine.Service = "gufo.service"
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Engines {
		if got := e.Settings().AllowedRPCPeers; len(got) != 2 {
			t.Errorf("settings peers: %v", got)
		}
	}
}
