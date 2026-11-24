package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A job on the llama-server engine, end to end over the fake machine: submitted over REST and
// over the command line, it runs with the baseline server stopped and the engine up, the
// record shows the engine and its image, and the baseline server is back afterwards. A
// forbidden flag is refused, by the check and by the API.
func TestEngineJobEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	const ref = "localhost/llamacpp-image:12d47ba-r2"
	id := strings.Repeat("7c", 32)
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+id+"\n"), 0o600))
	const server = `{"engine":"llama-server","image_tag":"12d47ba-r2","flags":{"--model":"fam/model-Q4.gguf","--ctx-size":"131072","--parallel":"4","--flash-attn":"on","--alias":"fam"},"memory_gib":100}`
	doc := func(name string) string {
		return `{"id":"` + name + `","owner":"e2e","priority":5,"server":` + server + `,"steps":[{"tool":"fake","args":["exp1","--spans","6","--sleep","0.4"]}]}`
	}
	write := func(name, text string) string {
		file := filepath.Join(d.dir, name)
		must(t, os.WriteFile(file, []byte(text), 0o600))
		return file
	}

	// refused: by validate (CLI) and by the API, with what is wrong
	for want, bad := range map[string]string{
		"server.flags: --host may not be set":                                      `{"engine":"llama-server","image_tag":"t1","flags":{"--host":"0.0.0.0"}}`,
		"server.flags: --rope-scale is not an allowed flag":                        `{"engine":"llama-server","image_tag":"t1","flags":{"--rope-scale":"2"}}`,
		"relative to the models root":                                              `{"engine":"llama-server","image_tag":"t1","flags":{"--model":"/etc/passwd"}}`,
		"server.volumes: not for engine llama-server":                              `{"engine":"llama-server","image_tag":"t1","volumes":{"~/.local/share/gufo/x":"/x"}}`,
		"server.image_tag: required for engine llama-server":                       `{"engine":"llama-server"}`,
		"server.memory_gib: a whole number of GiB from 1 to 1024":                  `{"engine":"llama-server","image_tag":"t1","memory_gib":2000}`,
		"server.engine: engine other is not configured (env-engine, llama-server)": `{"engine":"other","image_tag":"t1"}`,
	} {
		bad = `{"owner":"e2e","server":` + bad + `,"steps":[{"tool":"fake","args":["exp1"]}]}`
		if out, code := d.CLI("validate", write("bad.json", bad)); code == 0 || !strings.Contains(out, want) {
			t.Errorf("validate: want %q, got (%d) %s", want, code, out)
		}
		if code, body := d.API("POST", "/v1/jobs", bad); code < 400 || code >= 500 || !strings.Contains(toJSON(body), strings.SplitN(want, ":", 2)[0]) {
			t.Errorf("POST: want a refusal naming %q, got %d %v", want, code, body)
		}
	}
	if jobs := d.listJobs(t); len(jobs) != 0 {
		t.Fatalf("a refused job was stored: %v", jobs)
	}

	// the first job over REST, the second over the command line
	if code, body := d.API("POST", "/v1/jobs", doc("e1")); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	if out, code := d.CLI("add", write("e2.json", doc("e2"))); code != 0 {
		t.Fatalf("add: %d %s", code, out)
	}
	q := d.WaitQueue("the engine runs for e1", func(q map[string]any) bool {
		e, _ := q["engine"].(map[string]any)
		return e != nil && e["job"] == "e1" && e["healthy"] == true
	})
	if e := q["engine"].(map[string]any); e["name"] != "llama-server" || e["image_tag"] != "12d47ba-r2" {
		t.Errorf("engine in the state: %v", e)
	}
	if q["server_stopped"] != true || q["installed"] != "baseline" {
		t.Errorf("the baseline server during the job: stopped %v, installed %v", q["server_stopped"], q["installed"])
	}
	if engines, _ := q["engines"].([]any); len(engines) != 2 || engines[0] != "env-engine" || engines[1] != "llama-server" {
		t.Errorf("engines: %v", q["engines"])
	}
	if got := strings.TrimSpace(d.Machine("engine.active")); got != "nexus-llama-server.service" {
		t.Errorf("the engine unit during the job: %q", got)
	}
	if st := strings.TrimSpace(d.Machine("state")); st != "inactive" {
		t.Errorf("the baseline service during the job: %q", st)
	}
	for _, name := range []string{"e1", "e2"} {
		j := d.WaitJob(name, "done", "failed")
		run, _ := j["run"].(map[string]any)
		if j["state"] != "done" || run["engine"] != "llama-server" || run["engine_image"] != ref || run["image_id"] != id || run["server_stopped"] != true {
			t.Fatalf("%s: %v %v %v", name, j["state"], j["error"], run)
		}
		flags, _ := run["server_flags"].(string)
		if !strings.HasPrefix(flags, "llama-server --host 0.0.0.0 --port 8080 --no-webui ") || !strings.Contains(flags, "--model /models/fam/model-Q4.gguf") || strings.Contains(flags, "/path/to") {
			t.Errorf("%s server flags: %q", name, flags)
		}
		if spec, _ := j["spec"].(map[string]any); spec != nil {
			if srv, _ := spec["server"].(map[string]any); srv["engine"] != "llama-server" || srv["memory_gib"] != float64(100) || srv["image_name"] != "localhost/llamacpp-image" {
				t.Errorf("%s server in the spec: %v", name, srv)
			}
			// the stored job keeps the path relative to the models root
			if srv, _ := spec["server"].(map[string]any); srv != nil {
				if fl, _ := srv["flags"].(map[string]any); fl["--model"] != "fam/model-Q4.gguf" {
					t.Errorf("%s model path in the spec: %v", name, fl["--model"])
				}
			}
		}
	}
	d.WaitQueue("the baseline server is back", func(q map[string]any) bool {
		return q["current_job"] == nil && q["installed"] == "baseline" && q["server_stopped"] == nil && q["engine"] == nil
	})
	if n := d.slots(t); n != 4 {
		t.Errorf("%d slots at the end", n)
	}
	if d.Machine("engine.active") != "" {
		t.Error("the engine still runs")
	}
	if c := d.Machine("conflicts"); c != "" {
		t.Errorf("two servers ran for the port: %s", c)
	}
	log := d.Machine("engine.log")
	if strings.Count(log, "start ") != 2 || strings.Count(log, "stop ") != 2 || !strings.Contains(log, `"localhost/llamacpp-image:12d47ba-r2"`) || !strings.Contains(log, `"--memory","100g"`) {
		t.Errorf("engine log:\n%s", log)
	}
	if out, code := d.CLI("format", "--tools"); code != 0 || !strings.Contains(out, "engine llama-server: image localhost/llamacpp-image:TAG") {
		t.Errorf("format --tools: %d\n%s", code, out)
	}
	if out, code := d.CLI("list"); code != 0 || !strings.Contains(out, "engine") {
		t.Errorf("list: %d\n%s", code, out)
	}
}

// A job on the env engine, end to end over the fake machine: submitted over REST and over the
// command line, the directory is checked on the machine, the variables and the mounts are in the
// engine's command, the record shows the settings without a host path and the served model, and
// the job's view over the command line says so.
func TestEnvEngineJobEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	const ref = "localhost/example-engine:v1"
	id := strings.Repeat("5a", 32)
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+id+"\n"), 0o600))
	models := filepath.Join(d.dir, "machine", "fs", "path", "to", "models")
	must(t, os.MkdirAll(filepath.Join(models, "fam", "var", "tokenizer"), 0o755))
	const server = `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"65536","EXAMPLE_MODE":"fast","EXAMPLE_MODEL_FILE":"weights/m.bin"},"memory_gib":16}`
	doc := func(name, srv string) string {
		return `{"id":"` + name + `","owner":"e2e","priority":5,"server":` + srv + `,"steps":[{"tool":"fake","args":["exp1","--spans","3","--sleep","0.3"]}]}`
	}
	write := func(name, text string) string {
		file := filepath.Join(d.dir, name)
		must(t, os.WriteFile(file, []byte(text), 0o600))
		return file
	}
	// refused with what is wrong, by the check and by the API
	for want, bad := range map[string]string{
		"EXAMPLE_FETCH_URL is forbidden on this engine":                           `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_FETCH_URL":"http://example.invalid"}}`,
		"EXAMPLE_CTX takes an integer from 1024 to 1048576":                       `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"big"}}`,
		"server.flags: engine env-engine takes env, not flags":                    `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","flags":{"--x":"1"}}`,
		"server.models_dir: required for engine env-engine":                       `{"engine":"env-engine","image_tag":"v1","env":{"EXAMPLE_MODE":"fast"}}`,
		"server.models_dir: fam/missing is not a directory under the models root": `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/missing","env":{"EXAMPLE_MODE":"fast"}}`,
	} {
		bad = `{"owner":"e2e","server":` + bad + `,"steps":[{"tool":"fake","args":["exp1"]}]}`
		if out, code := d.CLI("validate", write("bad.json", bad)); code == 0 || !strings.Contains(out, want) {
			t.Errorf("validate: want %q, got (%d) %s", want, code, out)
		}
		if code, body := d.API("POST", "/v1/jobs", bad); code < 400 || code >= 500 || !strings.Contains(toJSON(body), strings.SplitN(want, ":", 2)[0]) {
			t.Errorf("POST: want a refusal naming %q, got %d %v", want, code, body)
		}
	}
	if code, body := d.API("POST", "/v1/jobs", doc("v1", server)); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	if out, code := d.CLI("add", write("v2.json", doc("v2", server))); code != 0 {
		t.Fatalf("add: %d %s", code, out)
	}
	d.WaitQueue("the env engine runs for v1", func(q map[string]any) bool {
		e, _ := q["engine"].(map[string]any)
		return e != nil && e["job"] == "v1" && e["name"] == "env-engine" && e["healthy"] == true
	})
	for _, name := range []string{"v1", "v2"} {
		j := d.WaitJob(name, "done", "failed")
		run, _ := j["run"].(map[string]any)
		if j["state"] != "done" || run["engine"] != "env-engine" || run["engine_image"] != ref || run["image_id"] != id {
			t.Fatalf("%s: %v %v %v", name, j["state"], j["error"], run)
		}
		if got, _ := run["server_flags"].(string); got != "EXAMPLE_CTX=65536 EXAMPLE_MODE=fast EXAMPLE_MODEL_FILE=/models/weights/m.bin" {
			t.Errorf("%s settings: %q", name, got)
		}
		if served, _ := run["served_models"].([]any); len(served) != 1 || served[0] != "example-model" {
			t.Errorf("%s served models: %v (%v)", name, run["served_models"], run["served_models_note"])
		}
		if mounts, _ := run["engine_mounts"].([]any); len(mounts) != 2 {
			t.Errorf("%s mounts: %v", name, run["engine_mounts"])
		}
		if spec, _ := j["spec"].(map[string]any); spec != nil {
			srv, _ := spec["server"].(map[string]any)
			env, _ := srv["env"].(map[string]any)
			if srv["models_dir"] != "fam/var" || env["EXAMPLE_MODEL_FILE"] != "weights/m.bin" {
				t.Errorf("%s server in the spec: %v", name, srv)
			}
		}
	}
	d.WaitQueue("the baseline server is back", func(q map[string]any) bool {
		return q["current_job"] == nil && q["installed"] == "baseline" && q["server_stopped"] == nil && q["engine"] == nil
	})
	if d.Machine("engine.active") != "" || d.Machine("conflicts") != "" {
		t.Errorf("engine still runs %q or two servers ran: %q", d.Machine("engine.active"), d.Machine("conflicts"))
	}
	log := d.Machine("engine.log")
	for _, want := range []string{`"-v","/path/to/models/fam/var:/models:ro"`, `"-v","/path/to/models/fam/var/tokenizer:/tokenizer:ro"`, `"-e","EXAMPLE_CTX=65536"`,
		`"-e","EXAMPLE_MODEL_FILE=/models/weights/m.bin"`, `"-p","127.0.0.1:8080:8731"`, `"localhost/example-engine:v1"`, `"--memory","16g"`} {
		if !strings.Contains(log, want) {
			t.Errorf("the engine log lacks %s:\n%s", want, log)
		}
	}
	if out, code := d.CLI("status", "v1"); code != 0 || !strings.Contains(out, "engine env-engine, image "+ref) || !strings.Contains(out, "models_dir fam/var") ||
		!strings.Contains(out, "serving: example-model") || !strings.Contains(out, "fam/var/tokenizer -> /tokenizer") {
		t.Errorf("status v1: %d\n%s", code, out)
	}
	if out, code := d.CLI("list"); code != 0 || !strings.Contains(out, "engine (serves example-model)") {
		t.Errorf("list: %d\n%s", code, out)
	}
	if out, code := d.CLI("format", "--tools"); code != 0 || !strings.Contains(out, "engine env-engine: image localhost/example-engine:TAG") || !strings.Contains(out, "takes env and models_dir") ||
		!strings.Contains(out, "EXAMPLE_CTX (an integer from 1024 to 1048576)") || !strings.Contains(out, "tokenizer -> /tokenizer") {
		t.Errorf("format --tools: %d\n%s", code, out)
	}
	if out, code := d.CLI("render", write("r.json", doc("r", server))); code != 0 || !strings.Contains(out, "mount (read-only): fam/var -> /models") || strings.Contains(out, "/path/to") {
		t.Errorf("render: %d\n%s", code, out)
	}
}

func toJSON(m map[string]any) string {
	var sb strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			sb.WriteString(x + "\n")
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(m)
	return sb.String()
}

func (d *Daemon) listJobs(t *testing.T) []any {
	t.Helper()
	_, body := d.API("GET", "/v1/jobs", "")
	jobs, _ := body["jobs"].([]any)
	return jobs
}
