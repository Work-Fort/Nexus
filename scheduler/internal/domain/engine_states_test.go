package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const (
	flagsStateDoc = `{"description":"a flags engine","server":{"engine":"llama-server","image_tag":"t1","flags":{"--model":"fam/m.gguf","--ctx-size":"4096","--parallel":"2"}}}`
	envStateDoc   = `{"description":"an env engine","server":{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"4096","EXAMPLE_MODE":"fast"}}}`
)

func mustState(t *testing.T, doc string) *domain.EngineState {
	t.Helper()
	desc, server, err := domain.ParseEngineStateDoc([]byte(doc), testkit.Policy(8080))
	if err != nil {
		t.Fatal(err)
	}
	return &domain.EngineState{Name: "s", Description: desc, Server: server, Hash: domain.EngineStateHash(server)}
}

func TestParseEngineStateDoc(t *testing.T) {
	p := testkit.Policy(8080)
	tests := []struct{ name, doc, want string }{
		{"flags engine", flagsStateDoc, ""},
		{"env engine", envStateDoc, ""},
		{"not an object", `[1]`, "an engine state is a JSON object"},
		{"unknown field", `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"a"},"steps":[]}`, "unknown field steps"},
		{"no server", `{"description":"x"}`, "server: an object with engine"},
		{"no engine", `{"server":{"image_tag":"1"}}`, "server.engine: required"},
		{"gufo block", `{"server":"baseline"}`, "server: an object with engine"},
		{"unknown engine", `{"server":{"engine":"nope","image_tag":"1"}}`, "not configured"},
		{"flag not allowed", `{"server":{"engine":"llama-server","image_tag":"1","flags":{"--host":"x"}}}`, "--host"},
		{"env forbidden", `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"a","env":{"EXAMPLE_FETCH_URL":"x"}}}`, "EXAMPLE_FETCH_URL"},
		{"env out of range", `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"a","env":{"EXAMPLE_CTX":"1"}}}`, "1024"},
		{"models_dir escapes", `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"../x"}}`, "models_dir"},
		{"refers to a state", `{"server":{"engine":"env-engine","engine_state":"x","image_tag":"v1"}}`, "cannot refer to another"},
		{"long description", `{"description":"` + strings.Repeat("x", 300) + `","server":{"engine":"env-engine","image_tag":"v1","models_dir":"a"}}`, "description"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := domain.ParseEngineStateDoc([]byte(tc.doc), p)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEngineStateHashFollowsContent(t *testing.T) {
	a, b := mustState(t, flagsStateDoc), mustState(t, flagsStateDoc)
	if a.Hash != b.Hash || len(a.Hash) != 64 {
		t.Fatalf("same content, hashes %q %q", a.Hash, b.Hash)
	}
	c := mustState(t, strings.Replace(flagsStateDoc, "4096", "8192", 1))
	if c.Hash == a.Hash {
		t.Error("changed content, same hash")
	}
}

func TestResolveEngineServer(t *testing.T) {
	p := testkit.Policy(8080)
	resolve := func(st *domain.EngineState, over string) (domain.ServerSpec, json.RawMessage, error) {
		raw, ov, err := domain.ResolveEngineServer(st, json.RawMessage(over))
		if err != nil {
			return domain.ServerSpec{}, nil, err
		}
		spec, problems := domain.ParseServerBlock(raw, p)
		if len(problems) > 0 {
			return domain.ServerSpec{}, nil, &domain.ValidationError{Problems: problems}
		}
		return spec, ov, nil
	}
	flags := mustState(t, flagsStateDoc)
	env := mustState(t, envStateDoc)

	t.Run("no overrides is the state", func(t *testing.T) {
		spec, ov, err := resolve(flags, `{"engine_state":"s"}`)
		if err != nil || ov != nil {
			t.Fatalf("%v %s", err, ov)
		}
		if spec.Key() != flags.Server.Key() {
			t.Errorf("key differs: %s vs %s", spec.Key(), flags.Server.Key())
		}
	})
	t.Run("a flag is replaced, added and removed alone", func(t *testing.T) {
		spec, ov, err := resolve(flags, `{"engine_state":"s","flags":{"--ctx-size":"8192","--jinja":true,"--parallel":null}}`)
		if err != nil {
			t.Fatal(err)
		}
		if spec.Flags["--ctx-size"].Value != "8192" || !spec.Flags["--jinja"].Bare || spec.Flags["--model"].Value != "fam/m.gguf" {
			t.Errorf("flags: %+v", spec.Flags)
		}
		if _, ok := spec.Flags["--parallel"]; ok {
			t.Error("--parallel was not removed")
		}
		if strings.Contains(string(ov), "engine_state") || !strings.Contains(string(ov), "--ctx-size") {
			t.Errorf("overrides: %s", ov)
		}
	})
	t.Run("env, tag, memory and models_dir", func(t *testing.T) {
		spec, _, err := resolve(env, `{"engine_state":"s","image_tag":"v2","memory_gib":32,"models_dir":"fam/other","env":{"EXAMPLE_MODE":"slow","EXAMPLE_TEMP":"0.5"}}`)
		if err != nil {
			t.Fatal(err)
		}
		if spec.ImageTag != "v2" || spec.MemoryGiB != 32 || spec.ModelsDir != "fam/other" ||
			spec.Env["EXAMPLE_MODE"] != "slow" || spec.Env["EXAMPLE_CTX"] != "4096" || spec.Env["EXAMPLE_TEMP"] != "0.5" {
			t.Errorf("spec: %+v", spec)
		}
	})
	t.Run("an override is checked like a job's", func(t *testing.T) {
		for over, want := range map[string]string{
			`{"engine_state":"s","env":{"EXAMPLE_CTX":"1"}}`:       "1024",
			`{"engine_state":"s","env":{"EXAMPLE_FETCH_URL":"x"}}`: "EXAMPLE_FETCH_URL",
			`{"engine_state":"s","models_dir":"../up"}`:            "models_dir",
			`{"engine_state":"s","flags":{"--x":"1"}}`:             "takes env, not flags",
			`{"engine_state":"s","image_tag":"bad tag"}`:           "image_tag",
		} {
			if _, _, err := resolve(env, over); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", over, err, want)
			}
		}
	})
	t.Run("the engine is the state's", func(t *testing.T) {
		_, _, err := domain.ResolveEngineServer(flags, json.RawMessage(`{"engine_state":"s","engine":"env-engine"}`))
		if err == nil || !strings.Contains(err.Error(), "server.engine") {
			t.Errorf("error %v", err)
		}
	})
}

func TestServerEngineState(t *testing.T) {
	for in, want := range map[string]string{`{"engine_state":"a-b"}`: "a-b", `"baseline"`: "", `{"image_tag":"1"}`: ""} {
		name, ok, err := domain.ServerEngineState(json.RawMessage(in))
		if err != nil || name != want || ok != (want != "") {
			t.Errorf("%s: %q %v %v", in, name, ok, err)
		}
	}
	if _, _, err := domain.ServerEngineState(json.RawMessage(`{"engine_state":"bad name"}`)); err == nil {
		t.Error("a bad name is accepted")
	}
}

// A stored state lists image_name (the daemon sets it); the document that comes back from a
// listing, edited, is accepted and gives the same state.
func TestEngineStateDocFromListingRoundTrips(t *testing.T) {
	st := mustState(t, envStateDoc)
	listed, err := json.Marshal(map[string]any{"description": st.Description, "server": st.Server})
	if err != nil || !strings.Contains(string(listed), "image_name") {
		t.Fatalf("listing: %s %v", listed, err)
	}
	_, server, err := domain.ParseEngineStateDoc(listed, testkit.Policy(8080))
	if err != nil {
		t.Fatal(err)
	}
	if domain.EngineStateHash(server) != st.Hash {
		t.Error("the round trip changed the state")
	}
}
