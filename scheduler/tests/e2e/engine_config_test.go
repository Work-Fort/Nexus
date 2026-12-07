package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A job on an engine that reads its settings from a config file, over the fake machine: the
// engine's command is "cat {config}", so its log holds the file the container was given. The
// job's settings are merged over the operator's defaults, a path key is under the models mount,
// the record and the render show the file, two jobs with the same settings share a variant and
// other settings are another one, and what the allowlist does not name is refused with its path.
func TestConfigFileEngineJobEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	const ref = "localhost/example-config-engine:v1"
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+strings.Repeat("3e", 32)+"\n"), 0o600))
	const server = `{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":8,"path":"fam/m.bin"}}}}`
	doc := func(name, srv string) string {
		return `{"id":"` + name + `","owner":"e2e","priority":5,"server":` + srv + `,"steps":[{"tool":"fake","args":["exp1","--spans","3","--sleep","0.3"]}]}`
	}
	write := func(name, text string) string {
		file := filepath.Join(d.dir, name)
		must(t, os.WriteFile(file, []byte(text), 0o600))
		return file
	}
	// refused at submit with the path named, by the check and by the API
	for want, bad := range map[string]string{
		"server.config.download_dir: is not an allowed setting":           `{"engine":"config-engine","image_tag":"v1","config":{"download_dir":"/tmp"}}`,
		"server.config.models.main.max-num-seqs: the value is 99":         `{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":99}}}}`,
		"server.config.models.main.max-num-seqs: a list is not a setting": `{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":[1]}}}}`,
		"server.config.models.main.path: takes a model path":              `{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"path":"../x"}}}}`,
		"server.flags: engine config-engine takes config, not flags":      `{"engine":"config-engine","image_tag":"v1","flags":{"--x":"1"}}`,
	} {
		bad = `{"owner":"e2e","server":` + bad + `,"steps":[{"tool":"fake","args":["exp1"]}]}`
		if out, code := d.CLI("validate", write("bad.json", bad)); code == 0 || !strings.Contains(out, want) {
			t.Errorf("validate: want %q, got (%d) %s", want, code, out)
		}
		if code, body := d.API("POST", "/v1/jobs", bad); code < 400 || code >= 500 || !strings.Contains(toJSON(body), strings.SplitN(want, ":", 2)[0]) {
			t.Errorf("POST: want a refusal naming %q, got %d %v", want, code, body)
		}
	}
	// the render, before anything runs: the file and its sha256 are part of the variant
	render := func(srv string) (map[string]any, map[string]any) {
		code, body := d.API("POST", "/v1/jobs/render", doc("r1", srv))
		if code != 200 {
			t.Fatalf("render: %d %v", code, body)
		}
		file, _ := body["config_file"].(map[string]any)
		return body, file
	}
	body, file := render(server)
	const rendered = "models:\n  main:\n    max-num-seqs: 8\n    path: \"/models/fam/m.bin\"\nserver:\n  log-level: \"info\"\n"
	if file == nil || file["text"] != rendered || file["path"] != "/etc/engine/config.yaml" || file["format"] != "yaml" || len(toStr(file["sha256"])) != 64 {
		t.Fatalf("the rendered file: %v", file)
	}
	sameBody, _ := render(`{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"path":"fam/m.bin","max-num-seqs":8.0}}}}`)
	otherBody, otherFile := render(`{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":9,"path":"fam/m.bin"}}}}`)
	if body["sha256"] != sameBody["sha256"] || body["sha256"] == otherBody["sha256"] || otherFile["sha256"] == file["sha256"] {
		t.Errorf("variant identity: %v %v %v", body["sha256"], sameBody["sha256"], otherBody["sha256"])
	}
	if cmd, _ := body["command"].([]any); len(cmd) != 2 || cmd[0] != "cat" || cmd[1] != "/etc/engine/config.yaml" {
		t.Errorf("the command: %v", body["command"])
	}

	if code, b := d.API("POST", "/v1/jobs", doc("c1", server)); code != 201 {
		t.Fatalf("POST: %d %v", code, b)
	}
	j := d.WaitJob("c1", "done", "failed")
	run, _ := j["run"].(map[string]any)
	if j["state"] != "done" || run["engine"] != "config-engine" {
		t.Fatalf("c1: %v %v %v", j["state"], j["error"], run)
	}
	rec, _ := run["engine_config"].(map[string]any)
	if rec == nil || rec["text"] != rendered || rec["sha256"] != file["sha256"] {
		t.Errorf("the record's file: %v", rec)
	}
	// the container read the file that was mounted: its command printed it into the engine's log
	if log := d.Machine("engine_log"); !strings.Contains(log, rendered) {
		t.Errorf("the engine's log holds not the rendered file:\n%s", log)
	}
	if on := d.Machine("engine.log"); !strings.Contains(on, `/results/c1/engine-config.yaml:/etc/engine/config.yaml:ro"`) || !strings.Contains(on, `"cat","/etc/engine/config.yaml"`) {
		t.Errorf("the engine's command line:\n%s", on)
	}
	disk, err := os.ReadFile(filepath.Join(d.dir, "results", "c1", "engine-config.yaml"))
	if err != nil || string(disk) != rendered {
		t.Errorf("the file in the job's directory: %v %q", err, disk)
	}
	// a path key that only the operator's base sets is under the models mount too, and a job that
	// leaves it alone gets the base's; the engine's log shows the file as the container read it
	if code, b := d.API("POST", "/v1/jobs", doc("c2", `{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":2}}}}`)); code != 201 {
		t.Fatalf("POST c2: %d %v", code, b)
	}
	if j := d.WaitJob("c2", "done", "failed"); j["state"] != "done" {
		t.Fatalf("c2: %v %v", j["state"], j["error"])
	}
	if log := d.Machine("engine_log"); !strings.Contains(log, "    max-num-seqs: 2\n    path: \"/models/base/w.bin\"\n") {
		t.Errorf("the base's path key is not under the models mount:\n%s", log)
	}
	// the record of the finished job, over the job's own render and the command line
	code, r := d.API("GET", "/v1/jobs/c1/render", "")
	if cf, _ := r["config_file"].(map[string]any); code != 200 || cf == nil || cf["sha256"] != file["sha256"] || r["sha256"] != body["sha256"] {
		t.Errorf("render of c1: %d %v", code, r)
	}
	if out, code := d.CLI("status", "c1"); code != 0 || !strings.Contains(out, "config file /etc/engine/config.yaml") || !strings.Contains(out, "max-num-seqs: 8") {
		t.Errorf("status c1: %d\n%s", code, out)
	}
	if out, code := d.CLI("format", "--tools"); code != 0 || !strings.Contains(out, "engine config-engine:") || !strings.Contains(out, "models.*.max-num-seqs (an integer from 1 to 16)") {
		t.Errorf("format --tools: %d\n%s", code, out)
	}
}

func toStr(v any) string { s, _ := v.(string); return s }
