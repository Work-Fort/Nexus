package metrics

import (
	"context"
	"errors"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type fakeSource struct {
	q    *domain.QueueState
	jobs map[string]*domain.Job
	last *domain.Job // the most recently finished job
	disk *domain.DiskStatus
	err  error
}

func (f *fakeSource) Queue(context.Context) (*domain.QueueState, error) { return f.q, f.err }
func (f *fakeSource) Get(_ context.Context, id string) (*service.JobDetail, error) {
	if j, ok := f.jobs[id]; ok {
		return &service.JobDetail{Job: j}, nil
	}
	return nil, domain.ErrNotFound
}
func (f *fakeSource) Disk(context.Context) (*domain.DiskStatus, error) {
	if f.disk == nil {
		return nil, domain.ErrDiskOff
	}
	return f.disk, nil
}
func (f *fakeSource) List(context.Context, domain.JobFilter) ([]*domain.Job, int, error) {
	if f.last == nil {
		return nil, 0, nil
	}
	return []*domain.Job{f.last}, 1, nil
}

func scrapeText(t *testing.T, m *Metrics, src Source) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler(src).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// series returns the sample lines of metrics whose name starts with prefix.
func series(text, prefix string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

func has(t *testing.T, text, line string) {
	t.Helper()
	if !strings.Contains(text+"\n", line+"\n") {
		t.Errorf("missing %q; the nexus series are:\n%s", line, strings.Join(series(text, "nexus_"), "\n"))
	}
}

func absent(t *testing.T, text, prefix string) {
	t.Helper()
	if got := series(text, prefix); len(got) != 0 {
		t.Errorf("%s should be absent: %v", prefix, got)
	}
}

func idle() *domain.QueueState {
	return &domain.QueueState{Installed: "baseline", UnitSHA: "288c97ab1589", Counts: map[string]int{"pending": 0, "done": 3}}
}

func runningJob(id string, started time.Time, progress *domain.StepProgress) *domain.Job {
	mem := 41.5
	j := &domain.Job{ID: id, Owner: "research", State: domain.JobRunning, StartedAt: &started}
	j.Spec.Steps = []domain.Step{{Tool: "cost", Args: []string{"exp3", "--cases", "PRIVATE argument text"}}, {Tool: "cost", Args: []string{"exp1"}}}
	j.Spec.Guards.MinMemAvailableGiB = 6
	j.Spec.Server = domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--cache-ram-bytes": {Value: "17179869184"}}}
	j.Run.ServerSHA = "c6c2edf759d56d88dd5531b38cb549a2c1a1ce43a620cb6e784bc20f02691e24"
	j.Run.Steps = []domain.StepResult{{Name: "01-cost-exp3", Tool: "cost", Outcome: domain.OutcomeRunning, StartedAt: &started, MinMemSeenGiB: &mem, Progress: progress}, {Name: "02-cost-exp1", Tool: "cost"}}
	return j
}

func TestIdle(t *testing.T) {
	m := New("08d9b3c28")
	text := scrapeText(t, m, &fakeSource{q: idle()})
	has(t, text, `nexus_up 1`)
	has(t, text, `nexus_installed_info{kind="baseline",sha="288c97ab1589",state=""} 1`)
	has(t, text, `nexus_queue_jobs{state="pending"} 0`)
	has(t, text, `nexus_queue_jobs{state="running"} 0`)
	has(t, text, `nexus_queue_jobs{state="paused"} 0`)
	has(t, text, `nexus_queue_paused 0`)
	has(t, text, `nexus_queue_halted 0`)
	has(t, text, `nexus_notifications_pending 0`)
	if got := series(text, "nexus_build_info"); len(got) != 1 || !strings.Contains(got[0], `version="08d9b3c28"`) || !strings.HasSuffix(got[0], " 1") {
		t.Errorf("build info: %v", got)
	}
	for _, prefix := range []string{"nexus_job_", "nexus_span_", "nexus_step_", "nexus_queue_run_fraction", "nexus_queue_eta_seconds", "nexus_guard_min", "nexus_mem_available"} {
		absent(t, text, prefix)
	}
	if strings.Contains(text, "go_gc") || strings.Contains(text, "go_goroutines") {
		t.Error("the Go runtime's own metrics are exported")
	}
}

func TestBtrfsSharedRootGauge(t *testing.T) {
	m := New("test")
	has(t, scrapeText(t, m, &fakeSource{q: idle()}), `nexus_storage_btrfs_shared_root 0`)
	m.SetBtrfsSharedRoot(true)
	has(t, scrapeText(t, m, &fakeSource{q: idle()}), `nexus_storage_btrfs_shared_root 1`)
	m.SetBtrfsSharedRoot(false)
	has(t, scrapeText(t, m, &fakeSource{q: idle()}), `nexus_storage_btrfs_shared_root 0`)
}

func TestRunningWithAndWithoutProgress(t *testing.T) {
	m := New("v1")
	started := time.Unix(1795000000, 0)
	frac, eta, mem := 0.25, 1200.0, 44.0
	q := idle()
	q.Installed, q.UnitSHA, q.CurrentJob = "variant", "c6c2edf759d5", "cachecmp-1"
	q.Counts = map[string]int{"pending": 2, "running": 1}
	q.Run = &domain.RunProgress{Fraction: 0.1, EtaSeconds: &eta}
	q.Progress = &domain.JobProgress{Fraction: &frac}
	q.MemAvailableGiB = &mem
	src := &fakeSource{q: q, jobs: map[string]*domain.Job{}}

	// a tool that says how far it is and what it is on
	src.jobs["cachecmp-1"] = runningJob("cachecmp-1", started, &domain.StepProgress{Done: 3, Total: 12, Current: "exp3-w102-rep1-ii@ram16g"})
	text := scrapeText(t, m, src)
	has(t, text, `nexus_job_running_info{image="",job_id="cachecmp-1",owner="research",server_kind="variant",server_sha="c6c2edf759d5",step="01-cost-exp3",step_index="1",subcommand="exp3",tool="cost"} 1`)
	has(t, text, `nexus_span_running_info{job_id="cachecmp-1",span="exp3-w102-rep1-ii@ram16g",step="01-cost-exp3"} 1`)
	// the image the server was started from, shortened; a job that runs with the server stopped
	withImage := runningJob("cachecmp-1", started, nil)
	withImage.Run.ImageID = strings.Repeat("ab", 32)
	src.jobs["cachecmp-1"] = withImage
	has(t, scrapeText(t, m, src), `nexus_job_running_info{image="abababababab",job_id="cachecmp-1",owner="research",server_kind="variant",server_sha="c6c2edf759d5",step="01-cost-exp3",step_index="1",subcommand="exp3",tool="cost"} 1`)
	withImage.Run.ImageID, withImage.Spec.Server = "not an id", domain.ServerSpec{Stopped: true}
	has(t, scrapeText(t, m, src), `nexus_job_running_info{image="",job_id="cachecmp-1",owner="research",server_kind="stopped",server_sha="c6c2edf759d5",step="01-cost-exp3",step_index="1",subcommand="exp3",tool="cost"} 1`)
	src.jobs["cachecmp-1"] = runningJob("cachecmp-1", started, &domain.StepProgress{Done: 3, Total: 12, Current: "exp3-w102-rep1-ii@ram16g"})
	has(t, text, `nexus_installed_info{kind="variant",sha="c6c2edf759d5",state=""} 1`)
	has(t, text, `nexus_job_started_timestamp_seconds{job_id="cachecmp-1"} 1.795e+09`)
	has(t, text, `nexus_step_started_timestamp_seconds{job_id="cachecmp-1",step="01-cost-exp3"} 1.795e+09`)
	has(t, text, `nexus_step_progress_done{job_id="cachecmp-1",step="01-cost-exp3"} 3`)
	has(t, text, `nexus_step_progress_total{job_id="cachecmp-1",step="01-cost-exp3"} 12`)
	has(t, text, `nexus_job_fraction{job_id="cachecmp-1"} 0.25`)
	has(t, text, `nexus_step_min_mem_available_bytes{job_id="cachecmp-1",step="01-cost-exp3"} 4.4560285696e+10`)
	has(t, text, `nexus_guard_min_mem_available_bytes{job_id="cachecmp-1"} 6.442450944e+09`)
	has(t, text, `nexus_mem_available_bytes 4.7244640256e+10`)
	has(t, text, `nexus_queue_jobs{state="pending"} 2`)
	has(t, text, `nexus_queue_jobs{state="running"} 1`)
	has(t, text, `nexus_queue_run_fraction 0.1`)
	has(t, text, `nexus_queue_eta_seconds 1200`)
	if strings.Contains(text, "PRIVATE") || strings.Contains(text, "--cases") || strings.Contains(text, "17179869184") {
		t.Error("arguments or flags are in the metrics")
	}

	// a tool that says nothing: no span, no progress, no fraction, and no estimate
	src.jobs["cachecmp-1"] = runningJob("cachecmp-1", started, nil)
	q.Progress, q.Run.EtaSeconds = &domain.JobProgress{}, nil
	text = scrapeText(t, m, src)
	if got := series(text, "nexus_job_running_info"); len(got) != 1 {
		t.Errorf("job info without progress: %v", got)
	}
	for _, prefix := range []string{"nexus_span_running_info", "nexus_step_progress", "nexus_job_fraction", "nexus_queue_eta_seconds"} {
		absent(t, text, prefix)
	}

	// a current unit that is not an id is left out, the rest stays
	src.jobs["cachecmp-1"] = runningJob("cachecmp-1", started, &domain.StepProgress{Done: 1, Total: 2, Current: "PRIVATE text, not an id"})
	text = scrapeText(t, m, src)
	absent(t, text, "nexus_span_running_info")
	has(t, text, `nexus_step_progress_done{job_id="cachecmp-1",step="01-cost-exp3"} 1`)

	// the job is over: every series that carried its labels is gone, not left at 0
	ended := time.Now().Add(-time.Second)
	done := runningJob("cachecmp-1", started, nil)
	done.State, done.FinishedAt = domain.JobDone, &ended
	src.last, src.jobs = done, map[string]*domain.Job{}
	q.CurrentJob, q.Progress, q.Installed, q.UnitSHA = "", nil, "baseline", "288c97ab1589"
	text = scrapeText(t, m, src)
	for _, prefix := range []string{"nexus_job_", "nexus_span_", "nexus_step_", "nexus_guard_min"} {
		absent(t, text, prefix)
	}
	if strings.Contains(text, "cachecmp-1") {
		t.Error("the finished job is still named in the metrics")
	}
}

func TestStateHaltedAndUnreadable(t *testing.T) {
	m := New("v1")
	q := idle()
	q.Installed, q.InstalledState, q.UnitSHA, q.Halted, q.Paused = "state", "serving-x", "aaaabbbbcccc", "foreign_unit", true
	q.Counts = map[string]int{"pending": 4, "paused": 1}
	text := scrapeText(t, m, &fakeSource{q: q})
	has(t, text, `nexus_installed_info{kind="state",sha="aaaabbbbcccc",state="serving-x"} 1`)
	has(t, text, `nexus_queue_halted 1`)
	has(t, text, `nexus_queue_paused 1`)
	has(t, text, `nexus_queue_jobs{state="paused"} 1`)
	has(t, text, `nexus_queue_jobs{state="pending"} 4`)
	absent(t, text, "nexus_job_")

	q.Installed, q.InstalledState = "foreign", ""
	has(t, scrapeText(t, m, &fakeSource{q: q}), `nexus_installed_info{kind="foreign",sha="aaaabbbbcccc",state=""} 1`)

	text = scrapeText(t, m, &fakeSource{err: errors.New("database is closed")})
	has(t, text, `nexus_up 0`)
	absent(t, text, "nexus_queue_")
	if strings.Contains(text, "database") {
		t.Error("an error's text is in the metrics")
	}
}

// A job that no scrape saw running is shown once more for a short time after it ended;
// a job that was seen is not, so that a join gives nothing outside the job.
func TestAJobBetweenTwoScrapes(t *testing.T) {
	m := New("v1")
	now := time.Now()
	m.started = now.Add(-time.Hour)
	started, ended := now.Add(-8*time.Second), now.Add(-3*time.Second)
	short := runningJob("quick", started, &domain.StepProgress{Done: 2, Total: 2, Current: "s02"})
	short.State, short.FinishedAt = domain.JobDone, &ended
	short.Run.Steps[0].Outcome = domain.OutcomeOK
	src := &fakeSource{q: idle(), last: short}
	text := scrapeText(t, m, src)
	if got := series(text, "nexus_job_running_info"); len(got) != 1 || !strings.Contains(got[0], `job_id="quick"`) || !strings.Contains(got[0], `step="01-cost-exp3"`) {
		t.Errorf("the job between two scrapes: %v", got)
	}
	absent(t, text, "nexus_span_running_info") // the unit is over; only the job is named
	absent(t, text, "nexus_job_fraction")

	m.now = func() time.Time { return now.Add(Grace + time.Second) }
	absent(t, scrapeText(t, m, src), "nexus_job_running_info") // the grace is over

	// a job a scrape saw running is not shown again after its end
	m.now = time.Now
	q := idle()
	q.CurrentJob = "seen"
	running := runningJob("seen", started, nil)
	scrapeText(t, m, &fakeSource{q: q, jobs: map[string]*domain.Job{"seen": running}})
	over := runningJob("seen", started, nil)
	over.State, over.FinishedAt = domain.JobDone, &ended
	absent(t, scrapeText(t, m, &fakeSource{q: idle(), last: over}), "nexus_job_running_info")

	// a job from before this daemon started is not shown either
	old := runningJob("old", now.Add(-2*time.Hour), nil)
	old.State, old.FinishedAt = domain.JobDone, &ended
	absent(t, scrapeText(t, m, &fakeSource{q: idle(), last: old}), "nexus_job_running_info")
}

func TestCountersAndBoundedSeries(t *testing.T) {
	m := New("v1")
	count := func(n int) int {
		q := idle()
		for i := 0; i < n; i++ {
			id := "job-" + strings.Repeat("x", i%9) + "-" + time.Duration(i).String()
			q.CurrentJob = id
			job := runningJob(id, time.Now(), &domain.StepProgress{Done: i, Total: n + 1, Current: "span-" + id})
			scrapeText(t, m, &fakeSource{q: q, jobs: map[string]*domain.Job{id: job}})
			m.StepFinished("cost", domain.OutcomeOK)
			m.SpanFinished("cost")
			m.JobFinished("done")
			m.ServerRestart("ok", 42)
		}
		text := scrapeText(t, m, &fakeSource{q: idle()})
		return len(series(text, "nexus_"))
	}
	few, many := count(2), count(200)
	if few != many {
		t.Errorf("the number of series grew with the number of jobs: %d after 2, %d after 200", few, many)
	}

	m.JobFinished("failed")
	m.StepFinished("cost", domain.OutcomeGuard)
	m.StepFinished("cost", domain.OutcomeYielded) // a tool's yield_exits status: the step is parked, not failed
	m.GuardTrip("memory")
	m.ServerRestart(domain.CodeHealthTimeout, 0)
	m.Notification("delivered")
	m.Notification("failed")
	m.LogEvents(map[string]int{"capture_refused:byte_capacity": 3, "snapshot_saved:": 2, "PRIVATE text:x": 9, "ok:not an id": 4})
	m.LogEvents(map[string]int{"capture_refused:byte_capacity": 1})
	m.ServerJournal("ok")
	m.ServerJournal("ok")
	m.ServerJournal("truncated")
	m.Reservation("grace")
	m.Reservation("unused")
	m.Reservation("unused")
	m.ServerJournal("zstd_missing") // anything else is an error: no free text becomes a label
	// text that is not an id never becomes a label value
	m.StepFinished("a tool with spaces", "an outcome\nwith a line break")
	text := scrapeText(t, m, &fakeSource{q: idle()})
	has(t, text, `nexus_jobs_finished_total{outcome="done"} 202`)
	has(t, text, `nexus_jobs_finished_total{outcome="failed"} 1`)
	has(t, text, `nexus_steps_finished_total{outcome="ok",tool="cost"} 202`)
	has(t, text, `nexus_steps_finished_total{outcome="guard",tool="cost"} 1`)
	has(t, text, `nexus_steps_finished_total{outcome="yielded",tool="cost"} 1`)
	has(t, text, `nexus_steps_finished_total{outcome="other",tool="other"} 1`)
	has(t, text, `nexus_spans_finished_total{tool="cost"} 202`)
	has(t, text, `nexus_server_restarts_total{outcome="ok"} 202`)
	has(t, text, `nexus_server_restarts_total{outcome="health_timeout"} 1`)
	has(t, text, `nexus_server_restart_seconds_bucket{le="45"} 202`)
	has(t, text, `nexus_server_restart_seconds_count 202`)
	has(t, text, `nexus_guard_trips_total{reason="memory"} 1`)
	has(t, text, `nexus_server_journal_captures_total{outcome="ok"} 2`)
	has(t, text, `nexus_server_journal_captures_total{outcome="truncated"} 1`)
	has(t, text, `nexus_server_journal_captures_total{outcome="error"} 1`)
	has(t, text, `nexus_reservations_total{end="grace"} 1`)
	has(t, text, `nexus_reservations_total{end="unused"} 2`)
	has(t, text, `nexus_notifications_total{outcome="delivered"} 1`)
	has(t, text, `nexus_notifications_total{outcome="failed"} 1`)
	has(t, text, `nexus_server_log_events_total{event="capture_refused",reason="byte_capacity"} 4`)
	has(t, text, `nexus_server_log_events_total{event="snapshot_saved",reason=""} 2`)
	if strings.Contains(text, "PRIVATE") || strings.Contains(text, "not an id") || strings.Contains(text, "spaces") {
		t.Error("text that is not an id is in the metrics")
	}
	// every label value in the whole output is id-like, a span name or empty
	value := regexp.MustCompile(`="([^"]*)"`)
	ok := regexp.MustCompile(`^[A-Za-z0-9._:+@-]{0,160}$`)
	for _, line := range series(text, "nexus_") {
		for _, mm := range value.FindAllStringSubmatch(line, -1) {
			if !ok.MatchString(mm[1]) {
				t.Errorf("label value %q in %s", mm[1], line)
			}
		}
	}
}

// nexus_step_stalled: 0 while the running step's progress moves, 1 while it is flagged
// stalled, for a main job and for a background job alike; absent without progress.
func TestStalledStepGauge(t *testing.T) {
	m := New("v1")
	started := time.Unix(1795000000, 0)
	q := idle()
	q.CurrentJob, q.Counts = "stall-1", map[string]int{"running": 1}
	src := &fakeSource{q: q, jobs: map[string]*domain.Job{}}
	src.jobs["stall-1"] = runningJob("stall-1", started, &domain.StepProgress{Done: 3, Total: 12})
	has(t, scrapeText(t, m, src), `nexus_step_stalled{job_id="stall-1",step="01-cost-exp3"} 0`)

	since := started
	src.jobs["stall-1"].Run.Steps[0].StalledSince = &since
	has(t, scrapeText(t, m, src), `nexus_step_stalled{job_id="stall-1",step="01-cost-exp3"} 1`)

	// a background job that is stalled
	q.CurrentJob, q.Background = "", []domain.BackgroundRun{{ID: "bg-1", State: "running", Step: "01-cost-exp3"}}
	bg := runningJob("bg-1", started, &domain.StepProgress{Done: 1, Total: 4})
	bg.Run.Steps[0].StalledSince = &since
	src.jobs["bg-1"] = bg
	text := scrapeText(t, m, src)
	has(t, text, `nexus_step_stalled{job_id="bg-1",step="01-cost-exp3"} 1`)
	if strings.Contains(text, `job_id="stall-1"`) {
		t.Error("a job that is no longer running still has series")
	}

	// no progress reported: no series at all
	src.jobs["bg-1"].Run.Steps[0].Progress = nil
	absent(t, scrapeText(t, m, src), "nexus_step_stalled")
}

// The GPU clocks' two series: applied while a setting is on (0 when not), and the sampled
// MHz per domain only while a step is sampled. Without the feature there is neither.
func TestGPUClockSeries(t *testing.T) {
	m := New("test")
	q := idle()
	text := scrapeText(t, m, &fakeSource{q: q})
	absent(t, text, "nexus_gpu_clock")

	q.GPUClocks = &domain.GPUQueue{Available: false, Reason: "no_device"}
	absent(t, scrapeText(t, m, &fakeSource{q: q}), "nexus_gpu_clock")

	q.GPUClocks = &domain.GPUQueue{Available: true, Level: "auto", Clocks: map[string]int{"sclk": 600, "mclk": 800}}
	text = scrapeText(t, m, &fakeSource{q: q})
	has(t, text, "nexus_gpu_clocks_applied 0")
	absent(t, text, "nexus_gpu_clock_mhz")

	q.GPUClocks = &domain.GPUQueue{Available: true, Pinned: true, Sampling: true, Level: "manual",
		Clocks: map[string]int{"sclk": 1500, "mclk": 1000, "fclk": 1600, "socclk": 900}}
	text = scrapeText(t, m, &fakeSource{q: q})
	has(t, text, "nexus_gpu_clocks_applied 1")
	for d, mhz := range map[string]string{"sclk": "1500", "mclk": "1000", "fclk": "1600", "socclk": "900"} {
		has(t, text, `nexus_gpu_clock_mhz{domain="`+d+`"} `+mhz)
	}
	// the label takes whatever clock names the device has
	q.GPUClocks = &domain.GPUQueue{Available: true, Sampling: true, Level: "locked", Clocks: map[string]int{"gfx": 1410}}
	has(t, scrapeText(t, m, &fakeSource{q: q}), `nexus_gpu_clock_mhz{domain="gfx"} 1410`)
}

// The disk series: free space per volume, unfinished downloads per model root, the scan's
// duration, and the counter of refused steps. Nothing is shown while the feature is off, and
// an unreadable volume has no free-space sample.
func TestDiskSeries(t *testing.T) {
	m := New("test")
	off := scrapeText(t, m, &fakeSource{q: idle()})
	if got := series(off, "nexus_disk_free_bytes"); len(got) != 0 {
		t.Errorf("series with the feature off: %v", got)
	}
	has(t, off, "nexus_disk_low_refusals_total 0")
	m.DiskLowRefusal()
	m.DiskLowRefusal()
	at := time.Now()
	d := &domain.DiskStatus{Enabled: true, ReadAt: &at, Scan: domain.DiskScanInfo{At: &at, Seconds: 41.5},
		Volumes: []domain.VolumeStatus{
			{Name: "root", Status: domain.VolumeLow, FreeBytes: 44 << 30},
			{Name: "cold", Status: domain.VolumeOK, FreeBytes: 500 << 30},
			{Name: "gone", Status: domain.VolumeUnknown},
			{Name: "usb", Status: domain.VolumeNotMounted},
			{Name: "not an id!", Status: domain.VolumeOK, FreeBytes: 1},
		},
		Roots: []domain.DiskRootStatus{
			{Name: "models", ModelRootScan: domain.ModelRootScan{Partials: domain.Partials{Bytes: 256 << 30}}},
			{Name: "usbroot", NotMounted: true, Volume: "usb", ModelRootScan: domain.ModelRootScan{Partials: domain.Partials{Bytes: 9}}},
			{Name: "missing", ModelRootScan: domain.ModelRootScan{Error: "not a directory"}},
		}}
	text := scrapeText(t, m, &fakeSource{q: idle(), disk: d})
	has(t, text, `nexus_disk_free_bytes{volume="root"} 4.7244640256e+10`)
	has(t, text, `nexus_disk_free_bytes{volume="cold"} 5.36870912e+11`)
	has(t, text, `nexus_disk_partials_bytes{root="models"} 2.74877906944e+11`)
	has(t, text, `nexus_disk_scan_seconds 41.5`)
	has(t, text, `nexus_disk_low_refusals_total 2`)
	has(t, text, `nexus_disk_mounted{volume="root"} 1`)
	has(t, text, `nexus_disk_mounted{volume="usb"} 0`)
	if got := series(text, "nexus_disk_mounted"); len(got) != 3 {
		t.Errorf("mounted series: %v", got)
	}
	if got := series(text, "nexus_disk_free_bytes"); len(got) != 2 {
		t.Errorf("free-space series: %v", got)
	}
	if got := series(text, "nexus_disk_partials_bytes"); len(got) != 1 {
		t.Errorf("partials series: %v", got)
	}
	// before the first scan there are no scan series
	d.Scan.At = nil
	if got := series(scrapeText(t, m, &fakeSource{q: idle(), disk: d}), "nexus_disk_scan_seconds"); len(got) != 0 {
		t.Errorf("scan series before a scan: %v", got)
	}
}
