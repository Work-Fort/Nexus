package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A job that restarts the server ends with run.server_journal on its record, the file in
// its results directory on the (fake) machine, and a count in the metrics. The record holds
// numbers, times and a relative path only.
func TestServerJournalEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("sj", ram16, 0, "--spans", "2")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob("sj", "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("sj ended %v\n%s", job["state"], d.Log())
	}
	run := job["run"].(map[string]any)
	sj, ok := run["server_journal"].(map[string]any)
	if !ok {
		t.Fatalf("no server_journal in the run: %v", run)
	}
	if sj["path"] != "server-journal.log.zst" || sj["load_in_window"] != true || sj["truncated"] != false || sj["error"] != nil {
		t.Errorf("server_journal: %v", sj)
	}
	since, err1 := time.Parse(time.RFC3339, sj["since"].(string))
	until, err2 := time.Parse(time.RFC3339, sj["until"].(string))
	if err1 != nil || err2 != nil || !until.After(since) || until.Sub(since) > 2*time.Minute {
		t.Errorf("window %v .. %v (%v %v)", sj["since"], sj["until"], err1, err2)
	}
	if _, ok := sj["bytes"].(float64); !ok {
		t.Errorf("bytes: %v", sj["bytes"])
	}
	file := filepath.Join(d.dir, "results", "sj", "server-journal.log.zst")
	if st, err := os.Stat(file); err != nil || float64(st.Size()) != sj["bytes"] {
		t.Errorf("file %s: %v %v", file, st, err)
	}
	if _, err := os.Stat(file + ".tmp"); err == nil {
		t.Error("the temporary file is left")
	}
	// the API serves no journal text: a path inside the record, nothing under the job's results
	if code, _ := d.API("GET", "/v1/jobs/sj/server-journal.log.zst", ""); code == 200 {
		t.Error("the API served the journal file")
	}
	_, text := d.scrape(t)
	if !strings.Contains(text, `nexus_server_journal_captures_total{outcome="ok"} 1`) {
		t.Errorf("metrics:\n%s", strings.Join(metricLines(text, "nexus_server_journal"), "\n"))
	}
}
