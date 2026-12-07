package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "nexus render" of a job on an engine prints everything that runs, for every kind of engine:
// the whole container command (image, devices, ports, extra arguments, mounts, variables and the
// command after the image, one option to a line), the rendered config file where the engine reads
// one, and no path of the host.
func TestRenderPrintsTheWholeRunCommand(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	must(t, os.MkdirAll(filepath.Join(d.dir, "machine", "fs", "path", "to", "models", "fam", "var", "tokenizer"), 0o755))
	render := func(server string) string {
		file := filepath.Join(d.dir, "render.json")
		must(t, os.WriteFile(file, []byte(`{"owner":"e2e","server":`+server+`,"steps":[{"tool":"fake","args":["exp1"]}]}`), 0o600))
		out, code := d.CLI("render", file)
		if code != 0 {
			t.Fatalf("render: %d\n%s", code, out)
		}
		if strings.Contains(out, "/path/to/models") || strings.Contains(out, d.dir) {
			t.Errorf("render shows a path of the host:\n%s", out)
		}
		return out
	}
	for name, tc := range map[string]struct {
		server string
		want   []string
	}{
		"flags": {`{"engine":"llama-server","image_tag":"t1","flags":{"--ctx-size":"4096","--model":"fam/m.gguf"}}`, []string{
			"podman run \\", "--device /dev/kfd \\", "--device /dev/dri/renderD128 \\", "    --init \\", "-v '<models root>:/models:ro' \\" /* quoted: < > */, "-p 127.0.0.1:8080:8080 \\",
			"localhost/llamacpp-image:t1 \\", "llama-server \\", "--port 8080 \\", "--ctx-size 4096 \\", "--model /models/fam/m.gguf"}},
		"env": {`{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"65536","EXAMPLE_MODEL_FILE":"w/m.bin"},"memory_gib":16}`, []string{
			"--memory 16g \\", "-v '<models root>/fam/var:/models:ro' \\", "-v '<models root>/fam/var/tokenizer:/tokenizer:ro' \\", "-e EXAMPLE_CTX=65536 \\",
			"-e EXAMPLE_MODEL_FILE=/models/w/m.bin \\", "-p 127.0.0.1:8080:8731 \\", "localhost/example-engine:v1"}},
		"config": {`{"engine":"config-engine","image_tag":"v1","config":{"models":{"main":{"max-num-seqs":8,"path":"fam/m.bin"}}}}`, []string{
			"-v '<models root>:/models:ro' \\", "-v '<job dir>/engine-config.yaml:/etc/engine/config.yaml:ro' \\", "-p 127.0.0.1:8080:8731 \\",
			"localhost/example-config-engine:v1 \\", "cat \\", "    /etc/engine/config.yaml", "config file /etc/engine/config.yaml (yaml, sha256 ", "    max-num-seqs: 8", `    path: "/models/fam/m.bin"`}},
	} {
		out := render(tc.server)
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: the render lacks %q:\n%s", name, w, out)
			}
		}
	}
}
