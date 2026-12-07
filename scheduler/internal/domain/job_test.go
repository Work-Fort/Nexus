package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const goodJob = `{"id":"j1","owner":"research","priority":3,"notes":"x",
 "server":{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}},
 "steps":[{"tool":"fake","args":["exp1","--reps","1"]}],
 "guards":{"min_mem_available_gib":6},"notify":{"spans":false}}`

// mutate returns goodJob with one top-level field replaced (or removed with "").
func mutate(t *testing.T, field, value string) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(goodJob), &doc); err != nil {
		t.Fatal(err)
	}
	if value == "" {
		delete(doc, field)
	} else {
		doc[field] = json.RawMessage(value)
	}
	b, _ := json.Marshal(doc)
	return b
}

func TestParseJobGoodAndDefaults(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob([]byte(goodJob), p)
	if err != nil {
		t.Fatal(err)
	}
	if job.Guards.StepTimeoutMin != 180 || job.Notify.Topic != "test-topic" || job.Notify.Spans || job.Priority != 3 {
		t.Errorf("defaults not applied: %+v", job)
	}
	if job.Server.Flags["--log-level"].Value != "debug" {
		t.Errorf("flags: %+v", job.Server.Flags)
	}
	min, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp3"]}]}`), p)
	if err != nil {
		t.Fatal(err)
	}
	if !min.Server.Baseline || min.Priority != 0 || min.ID != "" || !min.Notify.Spans {
		t.Errorf("minimal job: %+v", min)
	}
	// the stored form reads back to the same configuration
	b, _ := json.Marshal(job)
	var back domain.JobSpec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Server.Key() != job.Server.Key() || job.Server.Key() == min.Server.Key() {
		t.Error("server key does not survive a round trip, or does not tell configurations apart")
	}
}

func TestParseJobFlagValueForms(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob(mutate(t, "server", `{"flags":{"--a":null,"--b":true,"--c":42,"--d":"x/y:1"}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	f := job.Server.Flags
	if !f["--a"].Remove || !f["--b"].Bare || f["--c"].Value != "42" || f["--d"].Value != "x/y:1" {
		t.Errorf("flag forms: %+v", f)
	}
}

func TestParseJobConfiguredBaseURLIsDropped(t *testing.T) {
	p := testkit.Policy(8080)
	for _, steps := range []string{
		`[{"tool":"fake","args":["exp1","--base-url","http://localhost:8080","--reps","1"]}]`,
		`[{"tool":"fake","args":["exp1","--base-url=http://localhost:8080","--reps","1"]}]`,
	} {
		job, err := domain.ParseJob(mutate(t, "steps", steps), p)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(job.Steps[0].Args, " "); got != "exp1 --reps 1" {
			t.Errorf("args = %q", got)
		}
	}
}

func TestParseJobRejectsHostileJobs(t *testing.T) {
	p := testkit.Policy(8080)
	vol := "~/.local/share/gufo/cache"
	args := func(a ...string) string {
		b, _ := json.Marshal(append([]string{"exp1"}, a...))
		return `[{"tool":"fake","args":` + string(b) + `}]`
	}
	cases := []struct{ name, field, value string }{
		{"id path", "id", `"../x"`}, {"id slash", "id", `"a/b"`}, {"id status", "id", `"x.status"`}, {"id dot", "id", `".x"`},
		{"id shell", "id", `"x;id"`}, {"id long", "id", `"` + strings.Repeat("x", 49) + `"`}, {"id number", "id", `7`},
		{"owner space", "owner", `"a b"`}, {"owner missing", "owner", ""},
		{"priority text", "priority", `"high"`}, {"priority bool", "priority", `true`}, {"priority fraction", "priority", `1.5`},
		{"priority too high", "priority", `101`}, {"priority too low", "priority", `-101`},
		{"unknown field", "unit", `"[Container]"`},
		{"tool", "steps", `[{"tool":"bash","args":[]}]`}, {"tool path", "steps", `[{"tool":"/bin/sh","args":[]}]`},
		{"no steps", "steps", `[]`}, {"steps missing", "steps", ""}, {"args text", "steps", `[{"tool":"fake","args":"exp1; id"}]`},
		{"step key", "steps", `[{"tool":"fake","args":["exp1"],"shell":true}]`},
		{"subcommand", "steps", `[{"tool":"fake","args":["aggregate"]}]`},
		{"arg newline", "steps", args("--cases", "a\nb")}, {"out", "steps", args("--out", "/x")}, {"out=", "steps", args("--out=/x")},
		{"out prefix", "steps", args("--ou", "/x")}, {"tag", "steps", args("--config-tag", "x")}, {"flags", "steps", args("--server-flags=x")},
		{"base url", "steps", args("--base-url", "http://elsewhere:8080")}, {"base url=", "steps", args("--base-url=http://elsewhere:8080")},
		{"base prefix", "steps", args("--base", "http://elsewhere:8080")}, {"forbidden", "steps", args("--models", "/x.json")},
		{"restricted missing", "steps", `[{"tool":"bench","args":["run"]}]`},
		{"restricted value", "steps", `[{"tool":"bench","args":["run","--model-label","gemma26"]}]`},
		{"restricted prefix", "steps", `[{"tool":"bench","args":["run","--model-l=gemma26"]}]`},
		{"restricted no value", "steps", `[{"tool":"bench","args":["run","--model-label"]}]`},
		{"step timeout", "steps", `[{"tool":"fake","args":["exp1"],"timeout_min":"long"}]`},
		{"whole unit", "server", `"[Container]\nExec=sh"`}, {"unit key", "server", `{"unit":"x"}`}, {"empty variant", "server", `{}`},
		{"server list", "server", `["baseline"]`},
		{"flag name", "server", `{"flags":{"--x; id":"1"}}`}, {"flag upper", "server", `{"flags":{"--X":"1"}}`},
		{"flag short", "server", `{"flags":{"-x":"1"}}`}, {"value shell", "server", `{"flags":{"--a":"1; reboot"}}`},
		{"value subst", "server", `{"flags":{"--a":"$(id)"}}`}, {"value space", "server", `{"flags":{"--a":"1 --b 2"}}`},
		{"value flag", "server", `{"flags":{"--a":"--b"}}`}, {"value quote", "server", `{"flags":{"--a":"a'b"}}`},
		{"value list", "server", `{"flags":{"--a":["1"]}}`}, {"value false", "server", `{"flags":{"--a":false}}`},
		{"value fraction", "server", `{"flags":{"--a":1.5e3}}`},
		{"protected host", "server", `{"flags":{"--host":"1.2.3.4"}}`}, {"protected port", "server", `{"flags":{"--port":null}}`},
		{"tag latest", "server", `{"image_tag":"latest"}`}, {"tag shell", "server", `{"image_tag":"0.35.0;id"}`},
		{"tag repo", "server", `{"image_tag":"evil/repo:0.35.0"}`},
		{"vol absolute", "server", `{"volumes":{"/etc":"/x"}}`}, {"vol dotdot", "server", `{"volumes":{"~/.local/share/gufo/../../.ssh":"/x"}}`},
		{"vol ssh", "server", `{"volumes":{"~/.ssh":"/x"}}`}, {"vol whole prefix", "server", `{"volumes":{"~/.local/share/gufo/":"/x"}}`},
		{"vol cpath", "server", `{"volumes":{"` + vol + `":"/x/../y"}}`}, {"vol cpath rel", "server", `{"volumes":{"` + vol + `":"x"}}`},
		{"vol option", "server", `{"volumes":{"` + vol + `":"/x:rw,exec"}}`}, {"vol shell", "server", `{"volumes":{"` + vol + `;id":"/x"}}`},
		{"guard text", "guards", `{"min_mem_available_gib":"none"}`}, {"guard key", "guards", `{"disable":true}`},
		{"guard zero timeout", "guards", `{"job_timeout_min":0}`},
		{"topic", "notify", `{"topic":"a/b"}`}, {"spans text", "notify", `{"spans":"yes"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := domain.ParseJob(mutate(t, c.field, c.value), p)
			var ve *domain.ValidationError
			if !errors.As(err, &ve) || !errors.Is(err, domain.ErrInvalidJob) || len(ve.Problems) == 0 {
				t.Fatalf("accepted, or the wrong error: %v", err)
			}
			for _, problem := range ve.Problems {
				if strings.ContainsAny(problem, "\n\x00") {
					t.Errorf("a problem text holds a control character: %q", problem)
				}
			}
		})
	}
	for _, raw := range []string{`["not","an","object"]`, `null`, `{not json`, ``} {
		if _, err := domain.ParseJob([]byte(raw), p); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestBuildArgvAndStepName(t *testing.T) {
	p := testkit.Policy(8080)
	job, err := domain.ParseJob([]byte(goodJob), p)
	if err != nil {
		t.Fatal(err)
	}
	if got := domain.StepName(0, job.Steps[0]); got != "01-fake-exp1" {
		t.Errorf("step name = %q", got)
	}
	argv := domain.BuildArgv(p.Tools["fake"], job.Steps[0], map[string]string{
		domain.InjectOut: "/r/j1/01", domain.InjectJobID: "j1", domain.InjectServerFlags: "image=1 --a b", domain.InjectBaseURL: p.ServerBaseURL})
	got := strings.Join(argv[3:], "|")
	want := "exp1|--reps|1|--base-url|http://localhost:8080|--config-tag|j1|--out|/r/j1/01|--server-flags|image=1 --a b"
	if got != want {
		t.Errorf("argv = %q\nwant   %q", got, want)
	}
}

func TestDescribeFormat(t *testing.T) {
	f := domain.DescribeFormat(testkit.Policy(8080))
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"fake"`, `"--out":"out"`, `"priority_range":[-100,100]`, `"protected_flags":["--host","--port"]`, `"pending"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("format lacks %s", want)
		}
	}
	// the example in the description is itself a valid job for a matching allowlist
	p := testkit.Policy(8080)
	p.Tools["compaction_cost"] = p.Tools["fake"]
	if _, err := domain.ParseJob(f.Example, p); err != nil {
		t.Errorf("the format's example does not validate: %v", err)
	}
}
