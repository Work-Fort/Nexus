package e2e

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func (d *Daemon) scrape(t *testing.T) (int, string) {
	t.Helper()
	resp, err := http.Get("http://" + d.addr + "/metrics")
	if err != nil {
		t.Fatalf("scrape: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func metricLines(text, prefix string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

// A Prometheus scrape while a job runs, and after it: the join keys are there during the
// job and gone after it; what happened stays in the counters.
func TestMetricsScrape(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	code, text := d.scrape(t)
	if code != 200 || !strings.Contains(text, "nexus_up 1") || !strings.Contains(text, `nexus_installed_info{kind="baseline"`) || len(metricLines(text, "nexus_job_")) != 0 {
		t.Fatalf("idle scrape: %d\n%s", code, strings.Join(metricLines(text, "nexus_"), "\n"))
	}
	if !strings.Contains(text, "# TYPE nexus_queue_jobs gauge") || !strings.Contains(text, "# HELP nexus_installed_info") {
		t.Error("the text format lacks its HELP and TYPE lines")
	}

	runningStep(t, d, "mj", "--spans", "30", "--sleep", "0.2", "--progress", "yes")
	var during string
	span := regexp.MustCompile(`nexus_span_running_info\{job_id="mj",span="s[0-9]+",step="01-fake-exp1"\} 1`)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, during = d.scrape(t)
		if span.MatchString(during) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no span series during the job:\n%s", strings.Join(metricLines(during, "nexus_"), "\n"))
		}
	}
	info := metricLines(during, "nexus_job_running_info")
	if len(info) != 1 || !strings.Contains(info[0], `job_id="mj"`) || !strings.Contains(info[0], `owner="e2e"`) || !strings.Contains(info[0], `step="01-fake-exp1"`) ||
		!strings.Contains(info[0], `step_index="1"`) || !strings.Contains(info[0], `tool="fake"`) || !strings.Contains(info[0], `subcommand="exp1"`) ||
		!strings.Contains(info[0], `server_kind="variant"`) || !regexp.MustCompile(`server_sha="[0-9a-f]{12}"`).MatchString(info[0]) {
		t.Errorf("job info: %v", info)
	}
	for _, want := range []string{`nexus_step_progress_total{job_id="mj",step="01-fake-exp1"} 30`, `nexus_job_started_timestamp_seconds{job_id="mj"}`,
		`nexus_step_started_timestamp_seconds{job_id="mj",step="01-fake-exp1"}`, `nexus_job_fraction{job_id="mj"}`, `nexus_queue_jobs{state="running"} 1`,
		`nexus_installed_info{kind="variant"`, `nexus_guard_min_mem_available_bytes{job_id="mj"}`, `nexus_queue_run_fraction`} {
		if !strings.Contains(during, want) {
			t.Errorf("during the job, missing %s", want)
		}
	}
	if strings.Contains(during, "PRIVATE") || strings.Contains(during, d.dir) || strings.Contains(during, "--spans") {
		t.Error("text, a path or an argument is in the metrics")
	}

	d.WaitJob("mj", "done")
	d.WaitQueue("baseline", baselineIdle)
	_, after := d.scrape(t)
	for _, prefix := range []string{"nexus_job_", "nexus_span_", "nexus_step_", "nexus_guard_min"} {
		if got := metricLines(after, prefix); len(got) != 0 {
			t.Errorf("after the job, %s is still there: %v", prefix, got)
		}
	}
	for _, want := range []string{`nexus_jobs_finished_total{outcome="done"} 1`, `nexus_steps_finished_total{outcome="ok",tool="fake"} 1`,
		`nexus_spans_finished_total{tool="fake"} 30`, `nexus_server_restarts_total{outcome="ok"} 2`, `nexus_server_restart_seconds_count 2`,
		`nexus_installed_info{kind="baseline"`, `nexus_queue_jobs{state="running"} 0`, `nexus_notifications_pending 0`, `nexus_build_info{`} {
		if !strings.Contains(after, want) {
			t.Errorf("after the job, missing %s\n%s", want, strings.Join(metricLines(after, "nexus_"), "\n"))
		}
	}
	if got := metricLines(after, `nexus_notifications_total{outcome="delivered"}`); len(got) != 1 || strings.HasSuffix(got[0], " 0") {
		t.Errorf("delivered notifications: %v", got)
	}
}

func TestMetricsCanBeTurnedOff(t *testing.T) {
	d := NewDaemonDir(t)
	path := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	cfg, err := os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, append(cfg, []byte("metrics:\n  enabled: false\n")...), 0o600))
	d.Start()
	if code, _ := d.scrape(t); code != 404 {
		t.Errorf("/metrics with metrics.enabled false: %d", code)
	}
	if code, _ := d.API("GET", "/v1/queue", ""); code != 200 {
		t.Errorf("the API without metrics: %d", code)
	}
}
