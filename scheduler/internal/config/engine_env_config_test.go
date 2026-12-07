package config

import (
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The block of the first version, with the key llama_server and no name, loads unchanged:
// a job's engine is "llama-server" and its unit nexus-llama-server.
func TestOldEngineBlockStillLoads(t *testing.T) {
	c := load(t, engineDoc)
	e := c.Engines["llama_server"]
	if e == nil || e.Name != "llama-server" || e.Unit != "nexus-llama-server" || e.Params != "flags" || e.ModelsMount != "root" {
		t.Fatalf("the old block: %+v", e)
	}
	set := c.Policy().Engine("llama-server")
	if set == nil || set.TakesEnv() || set.JobDirMount() || set.Name != "llama-server" || set.UnitName() != "nexus-llama-server.service" {
		t.Fatalf("settings: %+v", set)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("validate: %v", err)
	}
	if got := domain.EngineCommand(set, domain.ServerSpec{Engine: "llama-server"}); strings.Join(got, " ") != "llama-server --host 0.0.0.0 --port 8080 --no-webui" {
		t.Errorf("the default command: %q", got)
	}
}

const twoEngines = engineDoc + `  env_engine:
    name: example
    params: env
    unit: nexus-example
    image_name: localhost/example-engine
    models_root_host: /path/to/models
    models_mount: job_dir
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 60
    allowed_env:
      EXAMPLE_CTX: {range: [1024, 1048576]}
      EXAMPLE_MODE: {pattern: "^(fast|slow)$"}
      EXAMPLE_TEMP: {positive_number: true}
    forbidden_env: [EXAMPLE_FETCH_URL, "EXAMPLE_DOWNLOAD*"]
    env_path_vars: [EXAMPLE_MODEL_FILE]
    extra_mounts:
      - {from: tokenizer, to: /tokenizer}
`

func TestSeveralEngines(t *testing.T) {
	c := load(t, twoEngines)
	p := c.Policy()
	if got := strings.Join(p.EngineNames(), ","); got != "example,llama-server" {
		t.Fatalf("engine names: %s", got)
	}
	e := p.Engine("example")
	if !e.TakesEnv() || !e.JobDirMount() || e.UnitName() != "nexus-example.service" || e.ContainerPort != 8731 || e.HealthTimeout != 60*time.Minute {
		t.Errorf("the env engine: %+v", e)
	}
	if r := e.AllowedEnv["EXAMPLE_CTX"]; r.Kind != domain.RuleRange || r.Min != 1024 || r.Max != 1048576 {
		t.Errorf("range rule: %+v", r)
	}
	if r := e.AllowedEnv["EXAMPLE_MODE"]; r.Kind != domain.RulePattern || r.Pattern != "^(fast|slow)$" {
		t.Errorf("pattern rule: %+v", r)
	}
	if r := e.AllowedEnv["EXAMPLE_TEMP"]; r.Kind != domain.RulePositive {
		t.Errorf("positive rule: %+v", r)
	}
	if !e.ForbiddenEnv("EXAMPLE_DOWNLOAD_X") || !e.ForbiddenEnv("EXAMPLE_FETCH_URL") || e.ForbiddenEnv("EXAMPLE_CTX") || !e.IsEnvPathVar("EXAMPLE_MODEL_FILE") {
		t.Error("forbidden or path variables not read")
	}
	if len(e.ExtraMounts) != 1 || e.ExtraMounts[0].From != "tokenizer" || e.ExtraMounts[0].To != "/tokenizer" {
		t.Errorf("extra mounts: %+v", e.ExtraMounts)
	}
	if got := domain.EngineCommand(e, domain.ServerSpec{Engine: "example"}); len(got) != 0 {
		t.Errorf("an env engine runs the image's own entry point: %q", got)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("validate: %v", err)
	}
	if info := domain.DescribeFormat(p).Engines; len(info) != 2 || info[0].Name != "example" || info[0].Params != "env" {
		t.Errorf("format: %+v", info)
	}
}

func TestEnvEngineConfigValidation(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"a rule with two kinds":          {"EXAMPLE_CTX: {range: [1024, 1048576]}", "EXAMPLE_CTX: {range: [1, 2], positive_number: true}", "exactly one of"},
		"a rule with no kind":            {"EXAMPLE_CTX: {range: [1024, 1048576]}", "EXAMPLE_CTX: {}", "exactly one of"},
		"a range of one number":          {"EXAMPLE_CTX: {range: [1024, 1048576]}", "EXAMPLE_CTX: {range: [1024]}", "exactly one of"},
		"a range upside down":            {"range: [1024, 1048576]", "range: [9, 1]", "allowed_env.EXAMPLE_CTX"},
		"an unanchored pattern":          {`pattern: "^(fast|slow)$"`, `pattern: "fast|slow"`, "allowed_env.EXAMPLE_MODE"},
		"an allowed and forbidden name":  {"forbidden_env: [EXAMPLE_FETCH_URL,", "forbidden_env: [EXAMPLE_CTX, EXAMPLE_FETCH_URL,", "forbidden_env too"},
		"a name that is not a name":      {"EXAMPLE_MODE: {pattern", "example-mode: {pattern", "not a variable name"},
		"flags on an env engine":         {"    params: env\n", "    params: env\n    allowed_flags: [--x]\n", "params: flags"},
		"an extra mount in the models":   {"to: /tokenizer", "to: /models/tok", "container_models"},
		"an extra mount without job_dir": {"models_mount: job_dir", "models_mount: root", "job_dir"},
		"an unknown params":              {"params: env", "params: args", "params"},
		"health timeout 121":             {"health_timeout_min: 60", "health_timeout_min: 121", "1 to 120"},
		"the same name twice":            {"name: example", "name: llama-server", "also the name"},
		"the same unit twice":            {"unit: nexus-example", "unit: nexus-llama-server", "unit of its own"},
		"a bad key":                      {"  env_engine:", "  Env.Engine:", "engines"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, strings.Replace(twoEngines, tc.from, tc.to, 1))
			cfg := yieldCfg(nil, 3)
			cfg.Engines = c.Engines
			if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The key becomes the name with dashes, and unit defaults from it.
func TestEngineNameFromKey(t *testing.T) {
	c := load(t, strings.Replace(twoEngines, "    name: example\n", "", 1))
	if p := c.Policy(); p.Engine("env-engine") == nil || p.Engine("env-engine").Unit != "nexus-example" {
		t.Errorf("names: %v", p.EngineNames())
	}
	c = load(t, strings.Replace(strings.Replace(twoEngines, "    name: example\n", "", 1), "    unit: nexus-example\n", "", 1))
	if got := c.Policy().Engine("env-engine").UnitName(); got != "nexus-env-engine.service" {
		t.Errorf("default unit: %s", got)
	}
}
