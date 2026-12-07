package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A job for another model family, through the command line: other slots and context,
// flags removed, a [Service] setting, a companion unit stopped while it runs.
func TestServerBlockEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	job := filepath.Join(d.dir, "other.json")
	must(t, os.WriteFile(job, []byte(`{"id":"other1","owner":"e2e",
 "server":{"flags":{"--model":"/models/other/Other-Q4.gguf","--served-model-name":"other","--sessions":6,"--context":102400,
   "--temperature":null,"--top-p":null,"--top-k":null,"--speculative":null,"--dflash-model":null},
  "service":{"MemorySwapMax":"0","TimeoutStartSec":"20min"},
  "companions":{"side-lock.service":"stop"}},
 "steps":[{"tool":"fake","args":["exp1","--model","other","--model-label","deepseek","--spans","3","--sleep","0.3"]}]}`), 0o600))

	out, code := d.CLI("render", job)
	for _, want := range []string{": MemorySwapMax=0\n", ": TimeoutStartSec=45min\n", ": TimeoutStartSec=20min\n", "--sessions 6 --context 102400", "--model /models/other/Other-Q4.gguf", "TimeoutStartSec=20min\nMemorySwapMax=0\n", "--- stopped while this unit is installed: side-lock.service\n"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("render (%d) does not show %q:\n%s", code, want, out)
		}
	}
	if strings.Contains(strings.Split(out, "--- diff against the baseline")[0], "--temperature") {
		t.Errorf("a removed flag is in the rendered unit:\n%s", out)
	}

	// what a job may not do, each with a message that names the rule
	for want, doc := range map[string]string{
		"--port may not be changed":                         `{"owner":"e","server":{"flags":{"--port":null}},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"only these settings may be set: MemoryHigh":        `{"owner":"e","server":{"service":{"ExecStartPre":"x"}},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"MemorySwapMax must be a size":                      `{"owner":"e","server":{"service":{"MemorySwapMax":"lots"}},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"only the companion units named in the daemon":      `{"owner":"e","server":{"companions":{"sshd.service":"stop"}},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"--mod is ambiguous: it abbreviates --model and":    `{"owner":"e","steps":[{"tool":"fake","args":["exp1","--mod","x"]}]}`,
		"--models is forbidden":                             `{"owner":"e","steps":[{"tool":"fake","args":["exp1","--models","x"]}]}`,
		"--ou abbreviates --out, which is set by the queue": `{"owner":"e","steps":[{"tool":"fake","args":["exp1","--ou","x"]}]}`,
		"--model-label must be one of qwen, deepseek":       `{"owner":"e","steps":[{"tool":"fake","args":["exp1","--model-l","llama"]}]}`,
		"--nope is not a flag of this tool":                 `{"owner":"e","steps":[{"tool":"fake","args":["exp1","--nope"]}]}`,
	} {
		bad := filepath.Join(d.dir, "bad.json")
		must(t, os.WriteFile(bad, []byte(doc), 0o600))
		if out, code := d.CLI("validate", bad); code == 0 || !strings.Contains(out, want) {
			t.Errorf("validate: want %q, got (%d) %s", want, code, out)
		}
	}

	// the format says what each tool accepts
	out, code = d.CLI("format", "--tools")
	for _, want := range []string{"fake\n", "first argument", "exp1 exp3", "--model-label", "if given, one of: qwen deepseek", "set by the queue", "--base-url --config-tag --out --server-flags", "forbidden", "--models"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("format --tools (%d) lacks %q:\n%s", code, want, out)
		}
	}
	if out, code = d.CLI("format"); code != 0 || !strings.Contains(out, `"service_settings"`) || !strings.Contains(out, `"side-lock.service"`) || !strings.Contains(out, `"deepseek"`) {
		t.Fatalf("format (%d):\n%s", code, out)
	}

	if out, code := d.CLI("add", job); code != 0 {
		t.Fatalf("add: %d %s", code, out)
	}
	d.WaitQueue("the companion is stopped while the job runs", func(q map[string]any) bool {
		list, _ := q["stopped_companions"].([]any)
		return q["current_job"] == "other1" && len(list) == 1 && list[0] == "side-lock.service"
	})
	if got := strings.TrimSpace(d.Machine("companion-side-lock.service")); got != "inactive" {
		t.Errorf("the companion during the job: %q", got)
	}
	n := -1
	for end := time.Now().Add(10 * time.Second); n != 6 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		n = d.slots(t) // the server is coming up: the companion is stopped before the wait for it
	}
	if n != 6 {
		t.Errorf("%d slots during the job, want the variant's 6", n)
	}
	unit := d.Machine("gufo.container")
	if !strings.Contains(unit, "\nMemorySwapMax=0\n") || !strings.Contains(unit, "\nTimeoutStartSec=20min\n") || strings.Contains(unit, "--temperature") {
		t.Error("the installed unit is not the rendered variant")
	}
	done := d.WaitJob("other1", "done", "failed")
	if done["state"] != "done" {
		t.Fatalf("the job: %v %v", done["state"], done["error"])
	}
	run, _ := done["run"].(map[string]any)
	props, _ := run["props"].(map[string]any)
	if props["total_slots"] != float64(6) || props["n_ctx"] != float64(102400) {
		t.Errorf("checked after the restart: %v", props)
	}
	if list, _ := run["stopped_companions"].([]any); len(list) != 1 || list[0] != "side-lock.service" {
		t.Errorf("the run record: %v", run["stopped_companions"])
	}
	d.WaitQueue("the baseline is back and the companion runs again", func(q map[string]any) bool {
		return q["current_job"] == nil && q["installed"] == "baseline" && q["stopped_companions"] == nil
	})
	if got := strings.TrimSpace(d.Machine("companion-side-lock.service")); got != "active" {
		t.Errorf("the companion after the job: %q", got)
	}
	if got := strings.Join(strings.Fields(d.Machine("companions.log")), " "); got != "stop side-lock.service start side-lock.service" {
		t.Errorf("companion commands: %s", got)
	}
	if n := d.slots(t); n != 4 {
		t.Errorf("%d slots after the job", n)
	}
}
