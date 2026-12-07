package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every post the daemon makes names the machine it comes from, whichever event caused it:
// a job and its steps, a reservation made and ended, the notification test. The machine is
// machine.name, so one topic can carry the posts of several machines.
func TestEveryPostCarriesTheMachineName(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("m1", ram16, 0)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if job := d.WaitJob("m1", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v", job["state"])
	}
	if out, code := d.CLI("reserve", "--owner", "alice", "--minutes", "5"); code != 0 {
		t.Fatalf("reserve: %s", out)
	}
	if out, code := d.CLI("reserve", "--cancel"); code != 0 {
		t.Fatalf("cancel: %s", out)
	}
	if out, code := d.CLI("notify", "test"); code != 0 {
		t.Fatalf("notify test: %s", out)
	}
	raw, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl"))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 4 {
		t.Fatalf("only %d posts:\n%s", len(lines), raw)
	}
	want, _ := os.Hostname()
	for _, line := range lines {
		var n struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if err := json.Unmarshal([]byte(line), &n); err != nil {
			t.Fatalf("not JSON: %q", line)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(n.Body), &body); err != nil {
			t.Fatalf("%q: body is not JSON: %q", n.Title, n.Body)
		}
		if got, _ := body["machine"].(string); got == "" || got != want {
			t.Errorf("%q: machine %q, want %q", n.Title, got, want)
		}
	}
}
