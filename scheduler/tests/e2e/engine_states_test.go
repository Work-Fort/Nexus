package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Engine states end to end: made, listed, verified, resolved and removed over the command
// line, REST and MCP; a job names one with an override over the command line and over REST;
// the job runs on the engine and keeps the resolved settings with the state's name and hash.
func TestEngineStatesEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	m := d.StartMCP()
	const ref = "localhost/llamacpp-image:12d47ba-r2"
	write := func(name, text string) string {
		file := filepath.Join(d.dir, name)
		must(t, os.WriteFile(file, []byte(text), 0o600))
		return file
	}
	const state = `{"description":"two slots","server":{"engine":"llama-server","image_tag":"12d47ba-r2","flags":{"--model":"fam/model-Q4.gguf","--ctx-size":"65536","--parallel":"2","--alias":"fam"},"memory_gib":100}}`

	if out, code := d.CLI("engine-state", "list"); code != 0 || !strings.Contains(out, "no engine states") {
		t.Fatalf("list of none: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "set", "two-slots", write("bad.json", `{"server":{"engine":"llama-server","image_tag":"t","flags":{"--host":"x"}}}`)); code == 0 || !strings.Contains(out, "--host") {
		t.Errorf("a bad state: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "set", "two-slots", write("st.json", state)); code != 0 || !strings.Contains(out, "created two-slots") {
		t.Fatalf("set: %d %s", code, out)
	}

	// the machine has no image yet: the check says so; with the image it passes
	if out, code := d.CLI("engine-state", "verify", "two-slots"); code == 0 || !strings.Contains(out, "is not on the test machine") {
		t.Errorf("verify without the image: %d %s", code, out)
	}
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+strings.Repeat("7c", 32)+"\n"), 0o600))
	if out, code := d.CLI("engine-state", "verify", "two-slots"); code != 0 || !strings.Contains(out, "ok") {
		t.Errorf("verify with the image: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "list"); code != 0 || !strings.Contains(out, "verified") || !strings.Contains(out, "two slots") {
		t.Errorf("list: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "show", "two-slots"); code != 0 || !strings.Contains(out, "version") || !strings.Contains(out, "--ctx-size") {
		t.Errorf("show: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "resolve", "two-slots", "--overrides", write("ov.json", `{"flags":{"--host":"x"}}`)); code == 0 || !strings.Contains(out, "problem:") {
		t.Errorf("resolve with a bad override: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "resolve", "two-slots", "--overrides", write("ov.json", `{"flags":{"--ctx-size":"32768"}}`)); code != 0 || !strings.Contains(out, "--ctx-size 32768") {
		t.Errorf("resolve: %d %s", code, out)
	}
	if out, code := d.CLI("format", "--tools"); code != 0 || !strings.Contains(out, "engine state two-slots") {
		t.Errorf("format: %d %s", code, out)
	}

	job := func(id, server string) string {
		return `{"id":"` + id + `","owner":"e2e","priority":5,"server":` + server + `,"steps":[{"tool":"fake","args":["exp1","--spans","2","--sleep","0.2"]}]}`
	}
	if code, body := d.API("POST", "/v1/jobs", job("bad1", `{"engine_state":"nobody"}`)); code != 422 || !strings.Contains(toJSON(body), "there is no engine state nobody") {
		t.Errorf("a job on an unknown state: %d %v", code, body)
	}
	if out, code := d.CLI("add", write("j1.json", job("es1", `{"engine_state":"two-slots","flags":{"--parallel":"4"}}`))); code != 0 {
		t.Fatalf("add: %d %s", code, out)
	}
	if code, body := d.API("POST", "/v1/jobs", job("es2", `{"engine_state":"two-slots"}`)); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	if out, code := d.CLI("engine-state", "list"); code != 0 || !strings.Contains(out, "QUEUED") {
		t.Errorf("list: %d %s", code, out)
	}

	// over MCP: the list, a resolve, and a submit dry run with a state
	list, _, isErr := m.Tool("engine_state_list", nil)
	if isErr || list["total"] != 1.0 {
		t.Fatalf("engine_state_list: %v", list)
	}
	res, _, isErr := m.Tool("engine_state_resolve", map[string]any{"name": "two-slots", "overrides": map[string]any{"image_tag": "12d47ba-r2"}})
	if isErr || res["server"] == nil {
		t.Fatalf("engine_state_resolve: %v", res)
	}
	if _, text, isErr := m.Tool("engine_state_set", map[string]any{"name": "mcp-made", "server": map[string]any{"engine": "llama-server", "image_tag": "12d47ba-r2", "flags": map[string]any{"--model": "a/b.gguf", "--flash-attn": "on"}}}); isErr {
		t.Fatalf("engine_state_set: %s", text)
	}
	if _, text, isErr := m.Tool("engine_state_set", map[string]any{"name": "mcp-bad", "server": map[string]any{"engine": "llama-server", "image_tag": "x", "flags": map[string]any{"--host": "x"}}}); !isErr || !strings.Contains(text, "invalid engine state") {
		t.Errorf("a bad engine_state_set: %v %s", isErr, text)
	}
	sub, _, isErr := m.Tool("job_submit", map[string]any{"dry_run": true, "job": map[string]any{
		"owner": "e2e", "server": map[string]any{"engine_state": "mcp-made", "flags": map[string]any{"--alias": "x"}},
		"steps": []any{map[string]any{"tool": "fake", "args": []any{"exp1"}}}}})
	if isErr || sub["valid"] != true {
		t.Fatalf("job_submit dry run: %v", sub)
	}
	if _, text, isErr := m.Tool("engine_state_remove", map[string]any{"name": "mcp-made"}); isErr {
		t.Errorf("engine_state_remove: %s", text)
	}

	for _, id := range []string{"es1", "es2"} {
		j := d.WaitJob(id, "done")
		spec := j["spec"].(map[string]any)
		ref := spec["engine_state"].(map[string]any)
		if ref["name"] != "two-slots" || len(ref["hash"].(string)) != 64 {
			t.Errorf("%s: engine_state %v", id, ref)
		}
		flags := spec["server"].(map[string]any)["flags"].(map[string]any)
		want := "2"
		if id == "es1" {
			want = "4"
			if ref["overrides"] == nil {
				t.Errorf("es1 has no overrides recorded: %v", ref)
			}
		}
		if flags["--parallel"] != want || flags["--ctx-size"] != "65536" {
			t.Errorf("%s: flags %v", id, flags)
		}
		if run := j["run"].(map[string]any); run["engine"] != "llama-server" || run["engine_image"] != ref0(t) {
			t.Errorf("%s: run %v", id, run)
		}
	}

	// the state is removed: finished jobs keep what they ran with
	if out, code := d.CLI("engine-state", "remove", "two-slots"); code != 0 || !strings.Contains(out, "removed") {
		t.Errorf("remove: %d %s", code, out)
	}
	if out, code := d.CLI("engine-state", "show", "two-slots"); code == 0 {
		t.Errorf("show after remove: %s", out)
	}
	j := d.WaitJob("es1", "done")
	if j["spec"].(map[string]any)["engine_state"].(map[string]any)["name"] != "two-slots" {
		t.Errorf("a finished job lost its state: %v", j["spec"])
	}
}

func ref0(*testing.T) string { return "localhost/llamacpp-image:12d47ba-r2" }
