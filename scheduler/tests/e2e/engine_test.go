package e2e

import (
	"os"
	"path/filepath"
	"sort"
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
		"server.flags: --host may not be set":                                                     `{"engine":"llama-server","image_tag":"t1","flags":{"--host":"0.0.0.0"}}`,
		"server.flags: --rope-scale is not an allowed flag":                                       `{"engine":"llama-server","image_tag":"t1","flags":{"--rope-scale":"2"}}`,
		"relative to the models root":                                                             `{"engine":"llama-server","image_tag":"t1","flags":{"--model":"/etc/passwd"}}`,
		"server.volumes: not for engine llama-server":                                             `{"engine":"llama-server","image_tag":"t1","volumes":{"~/.local/share/gufo/x":"/x"}}`,
		"server.image_tag: required for engine llama-server":                                      `{"engine":"llama-server"}`,
		"server.memory_gib: a whole number of GiB from 1 to 1024":                                 `{"engine":"llama-server","image_tag":"t1","memory_gib":2000}`,
		"server.engine: engine other is not configured (config-engine, env-engine, llama-server)": `{"engine":"other","image_tag":"t1"}`,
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
	if engines, _ := q["engines"].([]any); len(engines) != 3 || engines[0] != "config-engine" || engines[1] != "env-engine" || engines[2] != "llama-server" {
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

// The engine's container can outlive its unit. The daemon stops it by name and says so in the
// record; a container nothing removes halts the queue with engine_stop_failed, a detail that
// names it, and no baseline server; an unhalt removes it first; a stray container is removed
// before an engine starts and the queue says so.
func TestEngineContainerLeakEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	const ref = "localhost/example-engine:v1"
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+strings.Repeat("5a", 32)+"\n"), 0o600))
	must(t, os.MkdirAll(filepath.Join(d.dir, "machine", "fs", "path", "to", "models", "fam", "var", "tokenizer"), 0o755))
	const server = `{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_MODE":"fast"}}`
	job := func(name string) string {
		return `{"id":"` + name + `","owner":"e2e","server":` + server + `,"steps":[{"tool":"fake","args":["exp1","--spans","2","--sleep","0.2"]}]}`
	}
	machine := func(name string) string { return filepath.Join(d.dir, "machine", name) }
	baselineBack := func(q map[string]any) bool {
		return q["current_job"] == nil && q["installed"] == "baseline" && q["server_stopped"] == nil && q["engine"] == nil && q["halted"] == nil
	}
	listed := func() []string {
		files, _ := filepath.Glob(machine("containers/*.json"))
		return files
	}

	// 1. the container outlives the unit: the stop is by name
	must(t, os.WriteFile(machine("container_survives_unit"), nil, 0o600))
	if code, body := d.API("POST", "/v1/jobs", job("leak1")); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	j := d.WaitJob("leak1", "done", "failed")
	run, _ := j["run"].(map[string]any)
	if j["state"] != "done" || run["engine_stop"] != "stopped" || run["engine_container"] != "nexus-engine-leak1" {
		t.Fatalf("leak1: %v %v", j["state"], run)
	}
	d.WaitQueue("the baseline is back", baselineBack)
	if got := listed(); len(got) != 0 {
		t.Errorf("containers left: %v", got)
	}
	if log := d.Machine("engine.log"); !strings.Contains(log, "container-stop nexus-engine-leak1") || !strings.Contains(log, `"--name","nexus-engine-leak1","--label","nexus.engine=env-engine","--label","nexus.job=leak1"`) {
		t.Errorf("engine log:\n%s", log)
	}

	// 2. nothing removes it: the queue halts and Gufo stays off
	for _, sw := range []string{"container_survives_stop", "container_survives_all"} {
		must(t, os.WriteFile(machine(sw), nil, 0o600))
	}
	if code, body := d.API("POST", "/v1/jobs", job("leak2")); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	q := d.WaitQueue("the halt", func(q map[string]any) bool { return q["halted"] == "engine_stop_failed" })
	if detail, _ := q["halted_detail"].(string); !strings.Contains(detail, "nexus-engine-leak2") {
		t.Errorf("halted_detail: %v", q["halted_detail"])
	}
	j = d.WaitJob("leak2", "done", "failed")
	if run, _ := j["run"].(map[string]any); run["engine_stop"] != "failed" {
		t.Errorf("leak2 record: %v", run)
	}
	if strings.TrimSpace(d.Machine("state")) == "active" || d.Machine("conflicts") != "" {
		t.Errorf("the baseline server ran beside the container: state %q conflicts %q", d.Machine("state"), d.Machine("conflicts"))
	}

	// 3. the operator clears the machine and unhalts: the removal is first
	for _, sw := range []string{"container_survives_unit", "container_survives_stop", "container_survives_all"} {
		must(t, os.Remove(machine(sw)))
	}
	out, code := d.CLI("unhalt")
	if code != 0 || !strings.Contains(out, "containers are stopped and removed first") {
		t.Errorf("unhalt: %d %s", code, out)
	}
	d.WaitQueue("the baseline is back and nothing is halted", baselineBack)
	if got := listed(); len(got) != 0 {
		t.Errorf("containers left after the unhalt: %v", got)
	}

	// 4. a stray container goes before the next engine starts, and the queue says so
	stray := `{"name":"nexus-engine-ghost","image":"localhost/example-engine:v1","engine":"env-engine","job":"ghost","running":true}`
	must(t, os.MkdirAll(machine("containers"), 0o755))
	must(t, os.WriteFile(machine("containers/nexus-engine-ghost.json"), []byte(stray), 0o600))
	if code, body := d.API("POST", "/v1/jobs", job("after")); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	d.WaitJob("after", "done", "failed")
	// the unhalt's removal of leak2's container is on the list too (it is the queue's removal)
	q = d.WaitQueue("the stray container is reported", func(q map[string]any) bool {
		s, _ := q["engine_sweeps"].([]any)
		return len(s) == 2
	})
	var names []string
	for _, e := range q["engine_sweeps"].([]any) {
		s, _ := e.(map[string]any)
		names = append(names, s["container"].(string)+"/"+s["job"].(string))
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "nexus-engine-ghost/ghost,nexus-engine-leak2/leak2" {
		t.Errorf("sweeps: %v", names)
	}
	d.WaitQueue("the baseline is back", baselineBack)
}
