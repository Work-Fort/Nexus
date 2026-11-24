package config

import (
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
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
	if c.Engines.LlamaServer != nil || c.Policy().Engine(domain.EngineLlamaServer) != nil || len(domain.DescribeFormat(c.Policy()).Engines) != 0 {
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
	for _, f := range c.Engines.LlamaServer.AllowedFlags {
		if domain.ForbiddenEngineFlag(f) {
			t.Errorf("the example allows %s", f)
		}
	}
	if strings.Contains(string(Starter), "kazw") {
		t.Error("a name of a person in the starter")
	}
}
