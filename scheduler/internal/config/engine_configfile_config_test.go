package config

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const configFileEngine = engineDoc + `  config_engine:
    name: config-engine
    params: config_file
    unit: nexus-config-engine
    image_name: localhost/example-config-engine
    models_root_host: /path/to/models
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 60
    command: [server, --config, "{config}"]
    config_file: {container_path: /etc/engine/config.yaml, format: yaml}
    config_base:
      server: {log-level: info, port: 8731}
      models:
        main: {max-num-seqs: 4, dtype: auto}
      extra-list: [a, 2]
    allowed_config:
      models.*.max-num-seqs: {range: [1, 16]}
      models.*.dtype: {pattern: "^(auto|fp8)$"}
      server.log-level: {pattern: "^(info|debug)$"}
    config_path_keys: [models.*.path]
`

// The dotted patterns of allowed_config load as keys (not as nested objects) and the base keeps
// its nesting, numbers as integers.
func TestConfigFileEngineLoads(t *testing.T) {
	c := load(t, configFileEngine)
	e := c.Policy().Engine("config-engine")
	if e == nil || !e.TakesConfigFile() || e.ConfigFile.ContainerPath != "/etc/engine/config.yaml" || e.ConfigFile.Format != "yaml" {
		t.Fatalf("settings: %+v", e)
	}
	if r := e.AllowedConfig["models.*.max-num-seqs"]; r.Kind != domain.RuleRange || r.Min != 1 || r.Max != 16 {
		t.Errorf("rules: %+v", e.AllowedConfig)
	}
	if len(e.AllowedConfig) != 3 || len(e.ConfigPathKeys) != 1 {
		t.Errorf("allowed: %v %v", e.AllowedConfig, e.ConfigPathKeys)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Fatalf("validate: %v", err)
	}
	want := "extra-list:\n  - \"a\"\n  - 2\nmodels:\n  main:\n    dtype: \"auto\"\n    max-num-seqs: 4\nserver:\n  log-level: \"info\"\n  port: 8731\n"
	if got := domain.EngineConfigText(e, domain.ServerSpec{Engine: "config-engine"}); got != want {
		t.Errorf("rendered base:\n%s\nwant:\n%s", got, want)
	}
	if got := strings.Join(domain.EngineCommand(e, domain.ServerSpec{Engine: "config-engine"}), " "); got != "server --config /etc/engine/config.yaml" {
		t.Errorf("command: %s", got)
	}
}

// config_check holds the base to the rules that allowed_config gives, and every other part of
// the block to its own.
func TestConfigFileEngineValidation(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"a base value against its rule":  {"max-num-seqs: 4", "max-num-seqs: 99", "config_base.models.main.max-num-seqs"},
		"a base value against a pattern": {"dtype: auto", "dtype: bf16", "config_base.models.main.dtype"},
		"a rule with two kinds":          {"models.*.max-num-seqs: {range: [1, 16]}", "models.*.max-num-seqs: {range: [1, 2], positive_number: true}", "allowed_config.models.*.max-num-seqs"},
		"a pattern that is no path":      {"server.log-level:", "server..log-level:", "allowed_config"},
		"a format that is not yaml":      {"format: yaml", "format: toml", "config_file.format"},
		"no config_file":                 {"    config_file: {container_path: /etc/engine/config.yaml, format: yaml}\n", "", "config_file: required"},
		"flags on a config engine":       {"    command:", "    allowed_flags: [--x]\n    command:", "params: flags"},
		"config on a flags engine":       {"  llama_server:\n", "  llama_server:\n    config_base: {a: 1}\n", "params: config_file"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, strings.Replace(configFileEngine, tc.from, tc.to, 1))
			cfg := yieldCfg(nil, 3)
			cfg.Engines = c.Engines
			if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The enum rule loads for allowed_config and allowed_env, with typed values, and config check
// refuses an empty list and a list of lists.
func TestEnumRuleConfig(t *testing.T) {
	doc := strings.Replace(configFileEngine, "      server.log-level:", "      models.*.mode: {enum: [fast, 4, true, 0.5]}\n      server.log-level:", 1)
	c := load(t, doc)
	r := c.Policy().Engine("config-engine").AllowedConfig["models.*.mode"]
	if r.Kind != domain.RuleEnum || len(r.Enum) != 4 || r.Enum[0] != "fast" || r.Enum[1] != int64(4) || r.Enum[2] != true || r.Enum[3] != 0.5 {
		t.Errorf("rule: %+v", r)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Engines = c.Engines
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("validate: %v", err)
	}
	for name, bad := range map[string]string{"empty": "{enum: []}", "nested": "{enum: [[a]]}", "two kinds": "{enum: [a], range: [1, 2]}", "a group": "{enum: [{a: 1}]}"} {
		c := load(t, strings.Replace(doc, "{enum: [fast, 4, true, 0.5]}", bad, 1))
		cfg := yieldCfg(nil, 3)
		cfg.Engines = c.Engines
		if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "allowed_config.models.*.mode") {
			t.Errorf("%s: %v", name, err)
		}
	}
	env := strings.Replace(twoEngines, "EXAMPLE_MODE: {pattern", "EXAMPLE_MODE: {enum: [fast, slow]}\n      EXAMPLE_X: {pattern", 1)
	c = load(t, env)
	if r := c.Policy().Engine("example").AllowedEnv["EXAMPLE_MODE"]; r.Kind != domain.RuleEnum || r.Check("fast") != "" || r.Check("x") == "" {
		t.Errorf("env rule: %+v", r)
	}
}
