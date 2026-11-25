package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A job's own kind is set with the flag or in the document, checked against the daemon's
// kinds, stored with the job, and shown by list.
func TestJobKindOverTheCommandLineAndREST(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	file := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(file, []byte(jobDoc("k1", ram16, 0, "--spans", "1")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := d.CLI("add", "--kind", "verify", file); code != 0 || !strings.Contains(out, "queued k1") {
		t.Fatalf("add --kind verify: %d %s", code, out)
	}
	if job := d.WaitJob("k1", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v\n%s", job["state"], d.Log())
	}
	if _, job := d.API("GET", "/v1/jobs/k1", ""); job["spec"].(map[string]any)["kind"] != "verify" {
		t.Errorf("stored spec: %v", job["spec"])
	}
	out, _ := d.CLI("list")
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], "KIND") {
		t.Errorf("list has no KIND column: %q", lines[0])
	}
	found := false
	for _, line := range lines {
		found = found || (strings.Contains(line, " k1 ") && strings.Contains(line, "verify"))
	}
	if !found {
		t.Errorf("list does not show the kind of k1:\n%s", out)
	}
	// a kind the daemon does not define is refused, by the flag and in the document
	if out, code := d.CLI("add", "--kind", "nope", file); code == 0 || !strings.Contains(out, "kind: one of") {
		t.Errorf("add --kind nope: %d %s", code, out)
	}
	if out, code := d.CLI("validate", "--kind", "nope", file); code == 0 || !strings.Contains(out, "kind: one of") {
		t.Errorf("validate --kind nope: %d %s", code, out)
	}
	doc := strings.Replace(jobDoc("k2", ram16, 0), `{"id"`, `{"kind":"nope","id"`, 1)
	if code, body := d.API("POST", "/v1/jobs", doc); code != 422 && code != 400 {
		t.Errorf("a bad kind in the document: %d %v", code, body)
	}
	if _, f := d.API("GET", "/v1/job-format", ""); !strings.Contains(strings.Join(toStrings(f["kinds"]), ","), "other,verify") {
		t.Errorf("job format kinds: %v", f["kinds"])
	}
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
