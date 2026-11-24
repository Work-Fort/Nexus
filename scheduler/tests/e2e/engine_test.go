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
		"server.flags: --host may not be set":                                        `{"engine":"llama-server","image_tag":"t1","flags":{"--host":"0.0.0.0"}}`,
		"server.flags: --rope-scale is not an allowed flag":                          `{"engine":"llama-server","image_tag":"t1","flags":{"--rope-scale":"2"}}`,
		"relative to the models root":                                                `{"engine":"llama-server","image_tag":"t1","flags":{"--model":"/etc/passwd"}}`,
		"server.volumes: not for engine llama-server":                                `{"engine":"llama-server","image_tag":"t1","volumes":{"~/.local/share/gufo/x":"/x"}}`,
		"server.image_tag: required for engine llama-server":                         `{"engine":"llama-server"}`,
		"server.memory_gib: a whole number of GiB from 1 to 1024":                    `{"engine":"llama-server","image_tag":"t1","memory_gib":2000}`,
		"server.engine: one of llama-server (or left out for the baseline's server)": `{"engine":"other","image_tag":"t1"}`,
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
	if engines, _ := q["engines"].([]any); len(engines) != 1 || engines[0] != "llama-server" {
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
