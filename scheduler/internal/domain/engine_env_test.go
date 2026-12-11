package domain_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const envExample = `{"engine":"env-engine","image_tag":"v1","models_dir":"family/variant",` +
	`"env":{"EXAMPLE_CTX":"65536","EXAMPLE_MODE":"fast","EXAMPLE_TEMP":0.7,"EXAMPLE_MODEL_FILE":"weights/model.bin"},"memory_gib":64}`

// manyVars is a map of n variables (the names are not allowed ones: the count is checked first).
func manyVars(n int) string {
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		parts = append(parts, fmt.Sprintf(`"EXAMPLE_V%d":"1"`, i))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// An empty env map means what leaving the key out means: accepted, no variables.
func TestEnvEmptyMapSameAsOmitted(t *testing.T) {
	p := testkit.Policy(8080)
	empty, err := domain.ParseJob(engineJob(`{"engine":"env-engine","image_tag":"v1","models_dir":"family/variant","env":{}}`), p)
	if err != nil {
		t.Fatalf("an empty env map is refused: %v", err)
	}
	omitted, err := domain.ParseJob(engineJob(`{"engine":"env-engine","image_tag":"v1","models_dir":"family/variant"}`), p)
	if err != nil {
		t.Fatalf("leaving env out is refused: %v", err)
	}
	if len(empty.Server.Env) != 0 || len(omitted.Server.Env) != 0 {
		t.Errorf("variables: empty %v, omitted %v", empty.Server.Env, omitted.Server.Env)
	}
	if empty.Server.Key() != omitted.Server.Key() {
		t.Errorf("the server key differs: %q and %q", empty.Server.Key(), omitted.Server.Key())
	}
}

// The env engine's job documents: what is accepted and what is refused, with the reason.
func TestEnvEngineJobValidation(t *testing.T) {
	p := testkit.Policy(8080)
	env := func(e string) string {
		return `{"engine":"env-engine","image_tag":"v1","models_dir":"family/variant","env":` + e + `}`
	}
	tests := []struct {
		name, server, wantErr string // wantErr "" is accepted
	}{
		{"the example", strings.Replace(envExample, "0.7", `"0.7"`, 1), ""},
		{"a single variable", env(`{"EXAMPLE_MODE":"slow"}`), ""},
		{"an integer value", env(`{"EXAMPLE_CTX":4096}`), ""},
		{"a range's low end", env(`{"EXAMPLE_CTX":"1024"}`), ""},
		{"a range's high end", env(`{"EXAMPLE_CTX":"1048576"}`), ""},
		{"below the range", env(`{"EXAMPLE_CTX":"1023"}`), "allows 1024 to 1048576"},
		{"above the range", env(`{"EXAMPLE_CTX":"1048577"}`), "allows 1024 to 1048576"},
		{"a range value that is not an integer", env(`{"EXAMPLE_CTX":"1e5"}`), "takes an integer from 1024 to 1048576"},
		{"a range value with a decimal point", env(`{"EXAMPLE_CTX":"2048.5"}`), "takes an integer"},
		{"a pattern that does not match", env(`{"EXAMPLE_MODE":"medium"}`), "does not match the pattern ^(fast|slow)$"},
		{"a pattern that matches only a part", env(`{"EXAMPLE_MODE":"fast;rm"}`), "does not match the pattern"},
		{"a positive number", env(`{"EXAMPLE_TEMP":"0.5"}`), ""},
		{"zero is not positive", env(`{"EXAMPLE_TEMP":"0"}`), "takes a positive number"},
		{"a negative number", env(`{"EXAMPLE_TEMP":-1}`), "takes a positive number"},
		{"a number that is a word", env(`{"EXAMPLE_TEMP":"warm"}`), "takes a positive number"},
		{"a variable that is not allowed", env(`{"EXAMPLE_OTHER":"1"}`), "EXAMPLE_OTHER is not an allowed variable"},
		{"a system variable", env(`{"LD_PRELOAD":"/x.so"}`), "LD_PRELOAD is not an allowed variable"},
		{"a forbidden variable", env(`{"EXAMPLE_FETCH_URL":"http://x"}`), "EXAMPLE_FETCH_URL is forbidden on this engine"},
		{"a forbidden prefix", env(`{"EXAMPLE_DOWNLOAD_DIR":"x"}`), "EXAMPLE_DOWNLOAD_DIR is forbidden on this engine"},
		{"a name in lower case", env(`{"example_ctx":"4096"}`), "not a variable name"},
		{"a name with an equals sign", env(`{"EXAMPLE_CTX=1":"4096"}`), "not a variable name"},
		{"a value with a line break", env(`{"EXAMPLE_MODE":"fast\nslow"}`), "line break"},
		{"a value with a NUL", env(`{"EXAMPLE_MODE":"fast\u0000"}`), "line break or a NUL"},
		{"an empty value", env(`{"EXAMPLE_MODE":""}`), "is empty"},
		{"a value over the length", env(`{"EXAMPLE_MODE":"` + strings.Repeat("f", 300) + `"}`), "longer than 256"},
		{"a boolean value", env(`{"EXAMPLE_MODE":true}`), "a string or an integer"},
		{"an empty map is no variables", env(`{}`), ""},
		{"41 variables", env(manyVars(41)), "a map of variable name to value (0 to 40)"},
		{"null instead of a map", env(`null`), "a map of variable name to value"},
		{"a path variable", env(`{"EXAMPLE_MODEL_FILE":"weights/m.bin"}`), ""},
		{"an absolute path variable", env(`{"EXAMPLE_MODEL_FILE":"/etc/passwd"}`), "relative to the job's models dir"},
		{"a path variable with ..", env(`{"EXAMPLE_MODEL_FILE":"../x"}`), "relative to the job's models dir"},
		{"flags on an env engine", `{"engine":"env-engine","image_tag":"v1","models_dir":"a/b","flags":{"--x":"1"}}`, "takes env, not flags"},
		{"env on a flags engine", `{"engine":"llama-server","image_tag":"v1","env":{"EXAMPLE_CTX":"1"}}`, "takes flags, not env"},
		{"models_dir missing", `{"engine":"env-engine","image_tag":"v1","env":{"EXAMPLE_MODE":"fast"}}`, "models_dir: required"},
		{"models_dir absolute", `{"engine":"env-engine","image_tag":"v1","models_dir":"/etc","env":{"EXAMPLE_MODE":"fast"}}`, "models_dir: a directory relative to the models root"},
		{"models_dir with ..", `{"engine":"env-engine","image_tag":"v1","models_dir":"a/../b","env":{"EXAMPLE_MODE":"fast"}}`, "models_dir: a directory relative"},
		{"models_dir with an empty part", `{"engine":"env-engine","image_tag":"v1","models_dir":"a//b","env":{"EXAMPLE_MODE":"fast"}}`, "models_dir: a directory relative"},
		{"models_dir on a root-mount engine", `{"engine":"llama-server","image_tag":"v1","models_dir":"a/b"}`, "mounts the whole models root"},
		{"a volume", `{"engine":"env-engine","image_tag":"v1","models_dir":"a/b","env":{"EXAMPLE_MODE":"fast"},"volumes":{"~/x":"/x"}}`, "not for engine env-engine"},
		{"an unknown engine", `{"engine":"other","image_tag":"v1"}`, "engine other is not configured (env-engine, llama-server)"},
		{"memory out of range", `{"engine":"env-engine","image_tag":"v1","models_dir":"a/b","env":{"EXAMPLE_MODE":"fast"},"memory_gib":2000}`, "memory_gib"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job, err := domain.ParseJob(engineJob(tc.server), p)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if job.Server.Engine != "env-engine" || job.Server.ImageName != "localhost/example-engine" {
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

// A flag given as an empty string is refused with the way to say it right.
func TestEngineFlagEmptyValueSaysUseTrue(t *testing.T) {
	p := testkit.Policy(8080)
	_, err := domain.ParseJob(engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--jinja":""}}`), p)
	if err == nil || !strings.Contains(err.Error(), "use true for a flag without a value") {
		t.Errorf("error: %v", err)
	}
	if _, err := domain.ParseJob(engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--jinja":true}}`), p); err != nil {
		t.Errorf("true: %v", err)
	}
}

// The argv of an env engine: the one directory mounted at container_models, the extra mount
// read-only, the variables as -e words (a path variable under container_models), and the
// publish mapping that sends the host port to the container's other port.
func TestBuildEnvEngineArgv(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob(engineJob(strings.Replace(envExample, "0.7", `"0.7"`, 1)), p)
	if err != nil {
		t.Fatal(err)
	}
	set := p.Engine("env-engine")
	got, err := domain.BuildEngineArgv(set, job.Server, "job1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"podman", "run", "--rm", "--name", "nexus-engine-job1", "--label", "nexus.engine=env-engine", "--label", "nexus.job=job1", "--device", "/dev/example", "--init", "--oom-score-adj", "500", "--memory", "64g", "--memory-swap", "64g",
		"-v", "/path/to/models/family/variant:/models:ro",
		"-v", "/path/to/models/family/variant/tokenizer:/tokenizer:ro",
		"-e", "EXAMPLE_CTX=65536", "-e", "EXAMPLE_MODE=fast", "-e", "EXAMPLE_MODEL_FILE=/models/weights/model.bin", "-e", "EXAMPLE_TEMP=0.7",
		"-p", "127.0.0.1:8080:8731", "localhost/example-engine:v1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv:\n got %q\nwant %q", got, want)
	}
	// every mount is read-only, whatever the settings say
	for i, w := range got {
		if w == "-v" && !strings.HasSuffix(got[i+1], ":ro") {
			t.Errorf("a writable mount: %q", got[i+1])
		}
	}
	if rec := domain.EngineRecord(set, job.Server); !reflect.DeepEqual(rec, []string{"EXAMPLE_CTX=65536", "EXAMPLE_MODE=fast", "EXAMPLE_MODEL_FILE=/models/weights/model.bin", "EXAMPLE_TEMP=0.7"}) {
		t.Errorf("record: %q", rec)
	}
	if strings.Contains(strings.Join(domain.EngineRecord(set, job.Server), " "), "/path/to") {
		t.Error("the record holds a path of the host")
	}
	mounts := domain.EngineMounts(set, job.Server)
	wantMounts := []domain.EngineMount{{Source: "family/variant", Target: "/models", ReadOnly: true}, {Source: "family/variant/tokenizer", Target: "/tokenizer", ReadOnly: true}}
	if !reflect.DeepEqual(mounts, wantMounts) {
		t.Errorf("mounts: %+v", mounts)
	}
	if dirs := domain.EngineDirs(set, job.Server); !reflect.DeepEqual(dirs, []string{"family/variant", "family/variant/tokenizer"}) {
		t.Errorf("dirs: %q", dirs)
	}
	// the flags engine keeps mounting its whole root and has no dirs to look at
	llama := p.Engine(domain.EngineLlamaServer)
	lj, _ := domain.ParseJob(engineJob(engineExample), p)
	if m := domain.EngineMounts(llama, lj.Server); len(m) != 1 || m[0].Source != "" || m[0].Target != "/models" || domain.EngineDirs(llama, lj.Server) != nil {
		t.Errorf("a root mount: %+v", m)
	}
}

// An env engine with a command runs it after the image, with {port} filled in.
func TestEngineCommandAndPort(t *testing.T) {
	p := testkit.Policy(8080)
	set := *p.Engine("env-engine")
	set.Command = []string{"serve", "--listen", "0.0.0.0:{port}"}
	job, _ := domain.ParseJob(engineJob(strings.Replace(envExample, "0.7", `"0.7"`, 1)), p)
	got, err := domain.BuildEngineArgv(&set, job.Server, "job1")
	if err != nil {
		t.Fatal(err)
	}
	if tail := got[len(got)-3:]; !reflect.DeepEqual(tail, []string{"serve", "--listen", "0.0.0.0:8731"}) {
		t.Errorf("command: %q", tail)
	}
	// a flags engine with its own command
	llama := *p.Engine(domain.EngineLlamaServer)
	llama.Command = []string{"other-server", "--p", "{port}"}
	lj, _ := domain.ParseJob(engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--ctx-size":"4096"}}`), p)
	if c := domain.EngineCommand(&llama, lj.Server); !reflect.DeepEqual(c, []string{"other-server", "--p", "8080", "--ctx-size", "4096"}) {
		t.Errorf("command: %q", c)
	}
}

func TestEnvSpecRoundTripAndKey(t *testing.T) {
	p := testkit.Policy(8080)
	a, err := domain.ParseJob(engineJob(strings.Replace(envExample, "0.7", `"0.7"`, 1)), p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(a)
	var back domain.JobSpec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("the stored form is not read back: %v\n%s", err, b)
	}
	if !reflect.DeepEqual(back.Server, a.Server) || back.Server.ModelsDir != "family/variant" || back.Server.Env["EXAMPLE_MODE"] != "fast" {
		t.Errorf("round trip: %+v", back.Server)
	}
	changed, _ := domain.ParseJob(engineJob(strings.Replace(strings.Replace(envExample, "0.7", `"0.7"`, 1), "family/variant", "family/other", 1)), p)
	changed2, _ := domain.ParseJob(engineJob(strings.Replace(strings.Replace(envExample, "0.7", `"0.7"`, 1), `"fast"`, `"slow"`, 1)), p)
	if len(map[string]bool{a.Server.Key(): true, changed.Server.Key(): true, changed2.Server.Key(): true}) != 3 {
		t.Error("the keys do not tell models_dir and env apart")
	}
	// the form stored before there were env engines still reads back
	var old domain.JobSpec
	if err := json.Unmarshal([]byte(engineJob(engineExample)), &old); err != nil {
		t.Errorf("an older stored job: %v", err)
	}
}

func TestEnvRules(t *testing.T) {
	for _, tc := range []struct {
		rule domain.EnvRule
		v    string
		ok   bool
	}{
		{domain.EnvRule{Kind: domain.RuleRange, Min: 1, Max: 8}, "8", true},
		{domain.EnvRule{Kind: domain.RuleRange, Min: 1, Max: 8}, "0", false},
		{domain.EnvRule{Kind: domain.RuleRange, Min: 1, Max: 8}, " 3", false},
		{domain.EnvRule{Kind: domain.RuleRange, Min: 1, Max: 8}, "3 ", false},
		{domain.EnvRule{Kind: domain.RuleRange, Min: 1, Max: 8}, "-3", false},
		{domain.EnvRule{Kind: domain.RulePositive}, "0.001", true},
		{domain.EnvRule{Kind: domain.RulePositive}, "1e3", false},
		{domain.EnvRule{Kind: domain.RulePositive}, ".5", false},
		{domain.EnvRule{Kind: domain.RulePattern, Pattern: "^[a-z]+$"}, "abc", true},
		{domain.EnvRule{Kind: domain.RulePattern, Pattern: "^[a-z]+$"}, "abc1", false},
	} {
		if got := tc.rule.Check(tc.v) == ""; got != tc.ok {
			t.Errorf("%+v %q: accepted %v", tc.rule, tc.v, got)
		}
	}
	for name, r := range map[string]domain.EnvRule{
		"an unanchored pattern": {Kind: domain.RulePattern, Pattern: "abc"},
		"a pattern that breaks": {Kind: domain.RulePattern, Pattern: "^(a$"},
		"a range upside down":   {Kind: domain.RuleRange, Min: 5, Max: 1},
		"no kind":               {},
	} {
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnvEngineSettingsValidate(t *testing.T) {
	if err := testkit.EnvEngine().Validate(); err != nil {
		t.Fatalf("the test settings: %v", err)
	}
	tests := []struct {
		name string
		edit func(e *domain.EngineSettings)
		want string
	}{
		{"a bad name", func(e *domain.EngineSettings) { e.Name = "Env_Engine" }, "name"},
		{"an unknown params", func(e *domain.EngineSettings) { e.Params = "args" }, "params"},
		{"flags settings on an env engine", func(e *domain.EngineSettings) { e.AllowedFlags = []string{"--x"} }, "params: flags"},
		{"env settings on a flags engine", func(e *domain.EngineSettings) { e.Params = domain.ParamsFlags }, "params: env"},
		{"no variables", func(e *domain.EngineSettings) { e.AllowedEnv, e.EnvPathVars = nil, nil }, "at least one variable"},
		{"a bad variable name", func(e *domain.EngineSettings) { e.AllowedEnv["bad-name"] = domain.EnvRule{Kind: domain.RulePositive} }, "not a variable name"},
		{"an allowed and forbidden variable", func(e *domain.EngineSettings) { e.ForbiddenEnvNames = append(e.ForbiddenEnvNames, "EXAMPLE_CTX") }, "forbidden_env too"},
		{"an allowed variable under a forbidden prefix", func(e *domain.EngineSettings) { e.ForbiddenEnvNames = append(e.ForbiddenEnvNames, "EXAMPLE_C*") }, "forbidden_env too"},
		{"a path variable that has a rule", func(e *domain.EngineSettings) { e.EnvPathVars = append(e.EnvPathVars, "EXAMPLE_MODE") }, "env_path_vars too"},
		{"a bad rule", func(e *domain.EngineSettings) {
			e.AllowedEnv["EXAMPLE_MODE"] = domain.EnvRule{Kind: domain.RulePattern, Pattern: "fast"}
		}, "allowed_env.EXAMPLE_MODE"},
		{"a bad forbidden name", func(e *domain.EngineSettings) { e.ForbiddenEnvNames = []string{"lower"} }, "forbidden_env"},
		{"an unknown models_mount", func(e *domain.EngineSettings) { e.ModelsMount = "all" }, "models_mount"},
		{"extra mounts on a root mount", func(e *domain.EngineSettings) { e.ModelsMount = domain.MountRoot }, "job_dir"},
		{"an extra mount from an absolute path", func(e *domain.EngineSettings) { e.ExtraMounts[0].From = "/etc" }, "extra_mounts"},
		{"an extra mount from a parent", func(e *domain.EngineSettings) { e.ExtraMounts[0].From = "../x" }, "extra_mounts"},
		{"an extra mount into a relative path", func(e *domain.EngineSettings) { e.ExtraMounts[0].To = "tokenizer" }, "extra_mounts"},
		{"an extra mount into the models mount", func(e *domain.EngineSettings) { e.ExtraMounts[0].To = "/models/tok" }, "container_models"},
		{"an extra mount over the models mount", func(e *domain.EngineSettings) { e.ExtraMounts[0].To = "/models" }, "container_models"},
		{"two extra mounts at one place", func(e *domain.EngineSettings) {
			e.ExtraMounts = append(e.ExtraMounts, domain.ExtraMount{From: "other", To: "/tokenizer"})
		}, "used twice"},
		{"a command word that is empty", func(e *domain.EngineSettings) { e.Command = []string{"serve", ""} }, "command"},
	}
	for _, tc := range tests {
		e := testkit.EnvEngine()
		tc.edit(e)
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// Every engine of a policy is known by its name, and a stored job names one by its string
// alone (no policy).
func TestEnginesByName(t *testing.T) {
	p := testkit.Policy(8080)
	if got := strings.Join(p.EngineNames(), ","); got != "env-engine,llama-server" {
		t.Errorf("names: %s", got)
	}
	if p.EngineUnit("env-engine") != "nexus-env-engine.service" || p.EngineUnit("llama-server") != "nexus-llama-server.service" || p.EngineUnit("x") != "" {
		t.Error("the units are not told by name")
	}
	f := domain.DescribeFormat(p).Engines
	if len(f) != 2 || f[0].Params != "env" || f[0].ModelsMount != "job_dir" || len(f[0].ExtraMounts) != 1 || f[0].AllowedEnv["EXAMPLE_CTX"] != "an integer from 1024 to 1048576" ||
		f[1].Params != "flags" || f[1].ModelsMount != "root" {
		t.Errorf("format: %+v", f)
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "/path/to") {
		t.Error("the format shows a path of the machine")
	}
}
