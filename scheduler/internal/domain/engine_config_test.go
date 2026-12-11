package domain_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func configJob(config string) string {
	return `{"owner":"o","server":{"engine":"config-engine","image_tag":"v1","config":` + config + `},"steps":[{"tool":"fake","args":["exp1"]}]}`
}

func parseConfigJob(t *testing.T, config string) (domain.ServerSpec, error) {
	t.Helper()
	job, err := domain.ParseJob([]byte(configJob(config)), testkit.PolicyWithConfigEngine(8080))
	if err != nil {
		return domain.ServerSpec{}, err
	}
	return job.Server, nil
}

// A "*" matches exactly one segment: not none, not two.
func TestConfigPathMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"models.*.max-num-seqs", "models.main.max-num-seqs", true},
		{"models.*.max-num-seqs", "models.max-num-seqs", false},
		{"models.*.max-num-seqs", "models.a.b.max-num-seqs", false},
		{"models.*.max-num-seqs", "models.main.max-num-seqs.x", false},
		{"models.*.max-num-seqs", "models.main.other", false},
		{"server.log-level", "server.log-level", true},
		{"server.log-level", "server.log-levels", false},
		{"*", "a", true},
		{"*", "a.b", false},
	} {
		if got := domain.ConfigPathMatch(tc.pattern, strings.Split(tc.path, ".")); got != tc.want {
			t.Errorf("ConfigPathMatch(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

// Objects merge key by key, anything else of the job replaces the base's value, and neither
// argument is changed.
func TestMergeConfig(t *testing.T) {
	base := map[string]any{"a": map[string]any{"x": int64(1), "y": int64(2)}, "b": "keep", "l": []any{"p"}}
	over := map[string]any{"a": map[string]any{"y": int64(9), "z": true}, "l": []any{"q"}}
	got := domain.MergeConfig(base, over)
	want := map[string]any{"a": map[string]any{"x": int64(1), "y": int64(9), "z": true}, "b": "keep", "l": []any{"q"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merged %v, want %v", got, want)
	}
	if base["a"].(map[string]any)["y"] != int64(2) || over["a"].(map[string]any)["y"] != int64(9) {
		t.Error("an argument was changed")
	}
	got["a"].(map[string]any)["x"] = int64(100)
	if base["a"].(map[string]any)["x"] != int64(1) {
		t.Error("the result shares a map with the base")
	}
}

// A job's config is checked leaf by leaf: the path must match an allowed pattern and the value
// its rule; lists, null and unlisted paths are refused with the path named.
func TestConfigLeavesAreChecked(t *testing.T) {
	for want, config := range map[string]string{
		"server.config.models.main.secret: is not an allowed setting":      `{"models":{"main":{"secret":"x"}}}`,
		"server.config.models.main.max-num-seqs: the value is 99":          `{"models":{"main":{"max-num-seqs":99}}}`,
		"server.config.models.a.b.max-num-seqs: is not an allowed setting": `{"models":{"a":{"b":{"max-num-seqs":2}}}}`,
		"server.config.models.main.dtype: a list is not a setting":         `{"models":{"main":{"dtype":["auto"]}}}`,
		"server.config.models.main.dtype: null is not a setting":           `{"models":{"main":{"dtype":null}}}`,
		"server.config.download_dir: is not an allowed setting":            `{"download_dir":"/tmp"}`,
		"server.config.api_key: is not an allowed setting":                 `{"api_key":"abc"}`,
		"server.config.models.main.dtype: the value does not match":        `{"models":{"main":{"dtype":"bf16"}}}`,
		"server.config: an object of settings":                             `["a"]`,
	} {
		_, err := parseConfigJob(t, config)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("config %s: error %v, want one that holds %q", config, err, want)
		}
	}
	spec, err := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":8,"temperature":0.5,"dtype":"fp8"}},"server":{"log-level":"debug"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Config["server"].(map[string]any)["log-level"] != "debug" || spec.Config["models"].(map[string]any)["main"].(map[string]any)["max-num-seqs"] != int64(8) {
		t.Errorf("config: %v", spec.Config)
	}
	// an empty object is the same as none; flags and env are not for this engine
	empty, err := parseConfigJob(t, `{}`)
	if err != nil || empty.Config != nil {
		t.Errorf("empty: %v %v", empty.Config, err)
	}
	for want, server := range map[string]string{
		"server.flags: engine config-engine takes config, not flags": `{"engine":"config-engine","image_tag":"v1","flags":{"--x":"1"}}`,
		"server.env: engine config-engine takes config, not env":     `{"engine":"config-engine","image_tag":"v1","env":{"A":"1"}}`,
		"server.config: engine env-engine takes env, not config":     `{"engine":"env-engine","image_tag":"v1","models_dir":"a/b","config":{"a":1}}`,
	} {
		_, err := domain.ParseJob([]byte(`{"owner":"o","server":`+server+`,"steps":[{"tool":"fake","args":["exp1"]}]}`), testkit.PolicyWithConfigEngine(8080))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("server %s: error %v, want %q", server, err, want)
		}
	}
}

// A path key holds a model path relative to the models dir; it is joined under container_models
// and an absolute path or a ".." never gets through.
func TestConfigPathKeysAreConfined(t *testing.T) {
	for _, bad := range []string{"/etc/passwd", "../x", "a/../../x", "a//b", "a/", "", "./a", "/models/x"} {
		b, _ := json.Marshal(bad)
		_, err := parseConfigJob(t, `{"models":{"main":{"path":`+string(b)+`}}}`)
		if err == nil || !strings.Contains(err.Error(), "server.config.models.main.path: takes a model path relative to") {
			t.Errorf("path %q: error %v", bad, err)
		}
	}
	if _, err := parseConfigJob(t, `{"models":{"main":{"path":5}}}`); err == nil {
		t.Error("a number as a path was accepted")
	}
	spec, err := parseConfigJob(t, `{"models":{"main":{"path":"family/model-Q4.gguf"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	obj := domain.EngineConfigObject(testkit.ConfigEngine(), spec)
	if got := obj["models"].(map[string]any)["main"].(map[string]any)["path"]; got != "/models/family/model-Q4.gguf" {
		t.Errorf("the path in the file: %v", got)
	}
}

// The same object is the same bytes, whatever order it was built in, and the text is the base
// with the job's settings merged over it.
func TestEngineConfigRenderIsDeterministic(t *testing.T) {
	e := testkit.ConfigEngine()
	a, err := parseConfigJob(t, `{"models":{"main":{"temperature":0.25,"dtype":"fp8"}},"server":{"log-level":"debug"}}`)
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseConfigJob(t, `{"server":{"log-level":"debug"},"models":{"main":{"dtype":"fp8","temperature":0.250}}}`)
	if err != nil {
		t.Fatal(err)
	}
	ta, tb := domain.EngineConfigText(e, a), domain.EngineConfigText(e, b)
	if ta != tb {
		t.Errorf("two texts for one object:\n%s\n%s", ta, tb)
	}
	want := `models:
  main:
    dtype: "fp8"
    max-num-seqs: 4
    path: "/models/base.bin"
    temperature: 0.25
server:
  log-level: "debug"
  port: 8731
`
	if ta != want {
		t.Errorf("text:\n%s\nwant:\n%s", ta, want)
	}
	if domain.EngineConfigText(e, domain.ServerSpec{Engine: "config-engine"}) == ta {
		t.Error("the job's settings did not change the file")
	}
	// the whole number 2.0 and 2 are one value; keys that YAML would read as something else are quoted
	if got := domain.RenderConfigYAML(map[string]any{"yes": float64(2), "plain": "a: b", "t": true, "e": map[string]any{}}); got != "\"yes\": 2\nplain: \"a: b\"\nt: true\ne: {}\n" && got != "e: {}\nplain: \"a: b\"\nt: true\n\"yes\": 2\n" {
		t.Errorf("yaml: %q", got)
	}
}

// Two jobs with the same settings are the same server block and have the same key; other
// settings are another one. The engine state's hash follows the config too.
func TestConfigIsPartOfTheIdentity(t *testing.T) {
	a, _ := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":8}}}`)
	b, _ := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":8.0}}}`)
	c, _ := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":9}}}`)
	if a.Key() != b.Key() || a.Key() == c.Key() {
		t.Errorf("keys: %s %s %s", a.Key(), b.Key(), c.Key())
	}
	if domain.EngineStateHash(a) != domain.EngineStateHash(b) || domain.EngineStateHash(a) == domain.EngineStateHash(c) {
		t.Error("the state hash does not follow the config")
	}
	// what is stored reads back as the same block
	raw, _ := json.Marshal(a)
	var back domain.ServerSpec
	if err := json.Unmarshal(raw, &back); err != nil || back.Key() != a.Key() {
		t.Errorf("stored block: %v %v", err, string(raw))
	}
	e := testkit.ConfigEngine()
	if domain.EngineConfigSHA(domain.EngineConfigText(e, a)) != domain.EngineConfigSHA(domain.EngineConfigText(e, b)) ||
		domain.EngineConfigSHA(domain.EngineConfigText(e, a)) == domain.EngineConfigSHA(domain.EngineConfigText(e, c)) {
		t.Error("the file's sha256 does not follow the config")
	}
}

// An engine state's config override merges down to the settings; null removes one.
func TestEngineStateConfigOverride(t *testing.T) {
	p := testkit.PolicyWithConfigEngine(8080)
	_, spec, err := domain.ParseEngineStateDoc([]byte(`{"server":{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":8,"dtype":"fp8"}}}}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	st := &domain.EngineState{Name: "s", Server: spec}
	out, ov, err := domain.ResolveEngineServer(st, []byte(`{"engine_state":"s","config":{"models":{"main":{"dtype":null,"temperature":0.5}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	resolved, problems := domain.ParseServerBlock(out, p)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	main := resolved.Config["models"].(map[string]any)["main"].(map[string]any)
	if main["max-num-seqs"] != int64(8) || main["temperature"] != 0.5 || main["dtype"] != nil {
		t.Errorf("resolved: %v", resolved.Config)
	}
	if !strings.Contains(string(ov), `"config"`) {
		t.Errorf("overrides: %s", ov)
	}
	// an override that breaks the allowlist is refused with its path
	out, _, err = domain.ResolveEngineServer(st, []byte(`{"engine_state":"s","config":{"models":{"main":{"max-num-seqs":99}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, problems := domain.ParseServerBlock(out, p); len(problems) != 1 || !strings.Contains(problems[0], "server.config.models.main.max-num-seqs") {
		t.Errorf("problems: %v", problems)
	}
}

// The engine's own settings are checked: the base may hold any key, but where a key matches a
// pattern its value takes the rule.
func TestConfigEngineSettingsValidation(t *testing.T) {
	good := testkit.ConfigEngine()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for want, mod := range map[string]func(e *domain.EngineSettings){
		"config_base.models.main.max-num-seqs: the value is 99": func(e *domain.EngineSettings) {
			e.ConfigBase = map[string]any{"models": map[string]any{"main": map[string]any{"max-num-seqs": int64(99)}}}
		},
		"config_file.format":         func(e *domain.EngineSettings) { e.ConfigFile.Format = "toml" },
		"config_file.container_path": func(e *domain.EngineSettings) { e.ConfigFile.ContainerPath = "etc/x.yaml" },
		"config_file: required":      func(e *domain.EngineSettings) { e.ConfigFile = nil },
		"allowed_config: \"a..b\" is not a dotted path": func(e *domain.EngineSettings) {
			e.AllowedConfig["a..b"] = domain.EnvRule{Kind: domain.RulePositive}
		},
		"allowed_config: an engine with params: config_file needs at least one": func(e *domain.EngineSettings) {
			e.AllowedConfig, e.ConfigPathKeys = nil, nil
		},
		"config_base.a.\"\": a key":              func(e *domain.EngineSettings) { e.ConfigBase = map[string]any{"a": map[string]any{"": int64(1)}} },
		"for an engine with params: config_file": func(e *domain.EngineSettings) { e.Params = domain.ParamsFlags },
	} {
		e := testkit.ConfigEngine()
		mod(e)
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
	// a base key no pattern names is fine, and so is a list
	e := testkit.ConfigEngine()
	e.ConfigBase["anything"] = []any{"a", int64(1)}
	if err := e.Validate(); err != nil {
		t.Errorf("a base with any key: %v", err)
	}
	if got := domain.EngineConfigText(e, domain.ServerSpec{Engine: "config-engine"}); !strings.Contains(got, "anything:\n  - \"a\"\n  - 1\n") {
		t.Errorf("list in the base: %s", got)
	}
}

// The command's {config} is the container path, and the argv mounts the rendered file read-only
// there and has nothing else of the settings.
func TestBuildConfigEngineArgv(t *testing.T) {
	p := testkit.PolicyWithConfigEngine(8080)
	spec, err := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":8}}}`)
	if err != nil {
		t.Fatal(err)
	}
	set := p.Engine("config-engine")
	if _, err := domain.BuildEngineArgv(set, spec, "job1"); err == nil {
		t.Error("an argv without the file's place on the host")
	}
	got, err := domain.BuildEngineArgvFile(set, spec, "job1", "/results/job1/engine-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"podman", "run", "--rm", "--name", "nexus-engine-job1", "--label", "nexus.engine=config-engine", "--label", "nexus.job=job1",
		"--oom-score-adj", "500",
		"-v", "/path/to/models:/models:ro", "-v", "/results/job1/engine-config.yaml:/etc/engine/config.yaml:ro",
		"-p", "127.0.0.1:8080:8731", "localhost/example-config-engine:v1", "server", "--config", "/etc/engine/config.yaml"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv:\n got %q\nwant %q", got, want)
	}
}

// Keys of the object may have dots: a path is the list of keys, never joined and split again.
func TestConfigKeysWithDots(t *testing.T) {
	// a "*" is one key whatever it holds; the key "a.b" is one segment, not two
	if !domain.ConfigPathMatch("models.*.max-num-seqs", []string{"models", "qwen3.8-flash-next", "max-num-seqs"}) {
		t.Error("a dotted key does not match a *")
	}
	if domain.ConfigPathMatch("a.b", []string{"a.b"}) || domain.ConfigPathMatch("a.b.c", []string{"a.b", "c"}) {
		t.Error("a key with a dot matched a pattern of two segments")
	}
	if got := domain.FormatConfigPath([]string{"models", "qwen3.8-flash-next", "max-num-seqs"}); got != `models."qwen3.8-flash-next".max-num-seqs` {
		t.Errorf("path in words: %s", got)
	}
	spec, err := parseConfigJob(t, `{"models":{"qwen3.8-flash-next":{"max-num-seqs":2,"path":"fam/q.bin"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	text := domain.EngineConfigText(testkit.ConfigEngine(), spec)
	if !strings.Contains(text, "  \"qwen3.8-flash-next\":\n    max-num-seqs: 2\n    path: \"/models/fam/q.bin\"\n") {
		t.Errorf("rendered:\n%s", text)
	}
	// the error names the dotted key in quotes
	_, err = parseConfigJob(t, `{"models":{"qwen3.8-flash-next":{"max-num-seqs":99}}}`)
	if err == nil || !strings.Contains(err.Error(), `server.config.models."qwen3.8-flash-next".max-num-seqs: the value is 99`) {
		t.Errorf("error: %v", err)
	}
	_, err = parseConfigJob(t, `{"models":{"a.b":{"secret":1}}}`)
	if err == nil || !strings.Contains(err.Error(), `server.config.models."a.b".secret: is not an allowed setting`) {
		t.Errorf("error: %v", err)
	}
	// a slash, an empty key and a control character are refused
	for _, key := range []string{"a/b", "", "a\\u0001b", "a\\u0000"} {
		_, err := parseConfigJob(t, `{"models":{"`+key+`":{"max-num-seqs":2}}}`)
		if err == nil || !strings.Contains(err.Error(), "is not one a job may use") {
			t.Errorf("key %q: %v", key, err)
		}
	}
}

// The base may hold lists and groups at any depth and renders them; a job's setting may not
// replace a list or a group of the base.
func TestConfigBaseListsAndJobs(t *testing.T) {
	e := testkit.ConfigEngine()
	e.ConfigBase["aliases"] = []any{"a", map[string]any{"name": "b", "tags": []any{int64(1), true}}}
	e.AllowedConfig["aliases"] = domain.EnvRule{Kind: domain.RulePattern, Pattern: "^x$"}
	e.AllowedConfig["models.*"] = domain.EnvRule{Kind: domain.RulePattern, Pattern: "^x$"}
	text := domain.EngineConfigText(e, domain.ServerSpec{Engine: "config-engine"})
	if !strings.Contains(text, "aliases:\n  - \"a\"\n  -\n    name: \"b\"\n    tags:\n      - 1\n      - true\n") {
		t.Errorf("rendered:\n%s", text)
	}
	p := testkit.PolicyWithConfigEngine(8080)
	p.Engines["config-engine"] = e
	for want, config := range map[string]string{
		"server.config.aliases: would replace a list of the operator's defaults": `{"aliases":"x"}`,
		"server.config.models.main: would replace a group":                       `{"models":{"main":"x"}}`,
	} {
		_, err := domain.ParseJob([]byte(`{"owner":"o","server":{"engine":"config-engine","image_tag":"v1","config":`+config+`},"steps":[{"tool":"fake","args":["exp1"]}]}`), p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("config %s: %v", config, err)
		}
	}
}

// A range or a positive number takes a number in a config, not a string that looks like one;
// the same for the operator's base.
func TestConfigNumbersAreTyped(t *testing.T) {
	for want, config := range map[string]string{
		"server.config.models.main.max-num-seqs: the value takes an integer from 1 to 16 (a number, not a string)": `{"models":{"main":{"max-num-seqs":"4"}}}`,
		"server.config.models.main.max-num-seqs: the value takes an integer from 1 to 16":                          `{"models":{"main":{"max-num-seqs":4.5}}}`,
		"server.config.models.main.temperature: the value takes a positive number (a number, not a string)":        `{"models":{"main":{"temperature":"0.5"}}}`,
	} {
		if _, err := parseConfigJob(t, config); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("config %s: %v, want %q", config, err, want)
		}
	}
	if _, err := parseConfigJob(t, `{"models":{"main":{"max-num-seqs":4,"temperature":0.5}}}`); err != nil {
		t.Errorf("numbers: %v", err)
	}
	e := testkit.ConfigEngine()
	e.ConfigBase = map[string]any{"models": map[string]any{"main": map[string]any{"max-num-seqs": "4"}}}
	if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "config_base.models.main.max-num-seqs: the value takes an integer") {
		t.Errorf("a string in the base: %v", err)
	}
}

// The enum rule: a config setting is compared typed (4 is not "4", true is not "true"), an
// environment variable as text; the rule's own list is checked.
func TestEnumRule(t *testing.T) {
	e := testkit.ConfigEngine()
	e.AllowedConfig["models.*.mode"] = domain.EnvRule{Kind: domain.RuleEnum, Enum: []any{"fast", "slow", int64(4), true}}
	p := testkit.PolicyWithConfigEngine(8080)
	p.Engines["config-engine"] = e
	job := func(v string) error {
		_, err := domain.ParseJob([]byte(`{"owner":"o","server":{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"mode":`+v+`}}}},"steps":[{"tool":"fake","args":["exp1"]}]}`), p)
		return err
	}
	for _, ok := range []string{`"fast"`, `4`, `true`, `4.0`} {
		if err := job(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`"4"`, `"true"`, `5`, `"medium"`, `false`, `4.5`} {
		if err := job(bad); err == nil || !strings.Contains(err.Error(), `server.config.models.main.mode: the value is not one of "fast", "slow", 4, true`) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// the settings' own check
	for want, r := range map[string]domain.EnvRule{
		"an enum of 1 to 100 values":   {Kind: domain.RuleEnum},
		"an enum of strings, numbers":  {Kind: domain.RuleEnum, Enum: []any{[]any{"a"}}},
		"an enum of strings, numbers ": {Kind: domain.RuleEnum, Enum: []any{nil}},
	} {
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%v: %v", r, err)
		}
	}
	// an environment variable is compared as text
	env := domain.EnvRule{Kind: domain.RuleEnum, Enum: []any{"fast", int64(4)}}
	if env.Check("4") != "" || env.Check("fast") != "" || env.Check("5") == "" || env.Describe() != `one of "fast", 4` {
		t.Errorf("env: %q %q %q", env.Check("4"), env.Check("5"), env.Describe())
	}
	// the base is held to it too
	e.ConfigBase = map[string]any{"models": map[string]any{"main": map[string]any{"mode": "4"}}}
	if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "config_base.models.main.mode") {
		t.Errorf("base: %v", err)
	}
}

// A path key is resolved on the merged object, whether its value came from the operator's base or
// from the job, as an env_path_vars value is: joined under container_models, for the models root
// and for a job_dir mount alike. A bad value is refused wherever it comes from.
func TestConfigPathKeysResolveOnTheMergedObject(t *testing.T) {
	for _, mount := range []string{domain.MountRoot, domain.MountJobDir} {
		e := testkit.ConfigEngine()
		e.ModelsMount = mount
		e.ConfigBase = map[string]any{"models": map[string]any{
			"qwen3.8-flash-next": map[string]any{"path": "some-model.rad", "max-num-seqs": int64(4)},
			"other":              map[string]any{"path": "fam/o.bin"},
		}}
		if err := e.Validate(); err != nil {
			t.Fatalf("%s: %v", mount, err)
		}
		// base only
		got := domain.EngineConfigText(e, domain.ServerSpec{Engine: "config-engine"})
		for _, want := range []string{"    path: \"/models/some-model.rad\"\n", "    path: \"/models/fam/o.bin\"\n"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s base only: lacks %q:\n%s", mount, want, got)
			}
		}
		// the job overrides one of them; the other stays the base's, resolved
		p := testkit.PolicyWithConfigEngine(8080)
		p.Engines["config-engine"] = e
		dir := ""
		if mount == domain.MountJobDir {
			dir = `"models_dir":"fam/var",`
		}
		job, err := domain.ParseJob([]byte(`{"owner":"o","server":{"engine":"config-engine","image_tag":"v1",`+dir+`"config":{"models":{"qwen3.8-flash-next":{"path":"new/m.rad"}}}},"steps":[{"tool":"fake","args":["exp1"]}]}`), p)
		if err != nil {
			t.Fatal(err)
		}
		got = domain.EngineConfigText(e, job.Server)
		if !strings.Contains(got, "\"/models/new/m.rad\"") || strings.Contains(got, "some-model.rad") || !strings.Contains(got, "\"/models/fam/o.bin\"") || strings.Contains(got, "\"/models//") || strings.Contains(got, "/models/models") {
			t.Errorf("%s job override:\n%s", mount, got)
		}
	}
	// a bad value in the base is refused by the engine's own check; a bad one of a job at submit
	for _, bad := range []any{"/etc/passwd", "../x", "a/../../x", "a//b", "", int64(5), true} {
		e := testkit.ConfigEngine()
		e.ConfigBase = map[string]any{"models": map[string]any{"main": map[string]any{"path": bad}}}
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "config_base.models.main.path: a config_path_keys value is a model path") {
			t.Errorf("base %v: %v", bad, err)
		}
	}
	if _, err := parseConfigJob(t, `{"models":{"main":{"path":"/etc/passwd"}}}`); err == nil {
		t.Error("a job's absolute path was accepted")
	}
}
