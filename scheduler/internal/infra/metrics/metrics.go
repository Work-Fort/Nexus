// Package metrics exports what the queue is doing in the Prometheus text format, so that
// the machine's other telemetry (power, temperatures, the model server's own metrics) can
// be joined with the job, step and span that ran at the same moment.
//
// Label values are ids only: job ids, step and span names, tool names, short sha256,
// state names, outcome codes. Anything that is not id-like is left out. No notes,
// arguments, paths, host names or addresses.
package metrics

import (
	"context"
	"net/http"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Grace is how long the series of a job that no scrape ever saw running are kept after
// the job ended, so that one sample carries its labels: two scrape intervals of 15 s.
const Grace = 30 * time.Second

// Source is what the gauges are read from at each scrape: the same as "status" shows.
type Source interface {
	Queue(ctx context.Context) (*domain.QueueState, error)
	Get(ctx context.Context, id string) (*service.JobDetail, error)
	List(ctx context.Context, f domain.JobFilter) ([]*domain.Job, int, error)
	// Disk is the disk status; an error (it is off) leaves the disk series out.
	Disk(ctx context.Context) (*domain.DiskStatus, error)
}

// Metrics holds the registry and the counters. It is a domain.Recorder.
type Metrics struct {
	reg *prometheus.Registry

	jobs, steps, spans, restarts, guards, notes, logEvents, journals, reservations *prometheus.CounterVec
	resWakes, resKeepalives, resTimeouts                                           *prometheus.CounterVec
	diskRefusals                                                                   prometheus.Counter
	laneSeconds, energyJoules                                                      *prometheus.CounterVec
	restartSeconds                                                                 prometheus.Histogram
	btrfsSharedRoot                                                                prometheus.Gauge

	mu      sync.Mutex
	sampled map[string]bool // job ids that a scrape saw running (the last few)
	order   []string
	started time.Time
	now     func() time.Time
}

var _ domain.Recorder = (*Metrics)(nil)

// New returns the metrics with their own registry: nothing from the default registry.
func New(version string) *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry(), sampled: map[string]bool{}, started: time.Now(), now: time.Now}
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
		m.reg.MustRegister(c)
		return c
	}
	m.jobs = counter("nexus_jobs_finished_total", "Jobs that ended, by end state (done, failed, cancelled).", "outcome")
	m.steps = counter("nexus_steps_finished_total", "Steps that ended, by tool and outcome (ok, failed, yielded: the tool asked to be run again, and so on).", "tool", "outcome")
	m.spans = counter("nexus_spans_finished_total", "Result spans collected, by tool.", "tool")
	m.restarts = counter("nexus_server_restarts_total", "Restarts of the model server by the queue: ok, or why it did not come up as expected.", "outcome")
	m.guards = counter("nexus_guard_trips_total", "Steps stopped by a guard, by reason (memory, unreadable).", "reason")
	m.notes = counter("nexus_notifications_total", "Tries to post a notification: delivered, failed (kept for another try), dropped.", "outcome")
	m.logEvents = counter("nexus_server_log_events_total", "Events counted in the model server's log during jobs, by event and reason.", "event", "reason")
	m.journals = counter("nexus_server_journal_captures_total", "Saves of the model server's journal for a job's window: ok, truncated (cut at the size cap), error.", "outcome")
	m.reservations = counter("nexus_reservations_total", "Reservations of the main lane that ended, by how: time (the deadline), grace (the owner had no job for the grace period), cancelled, unused (the deadline passed and no job of the owner had started).", "end")
	m.resWakes = counter("nexus_resource_wakes_total", "Wake commands run for a resource, by resource and outcome (ok, failed).", "resource", "outcome")
	m.resKeepalives = counter("nexus_resource_keepalives_total", "Keepalive commands run for a resource, by resource and outcome (ok, failed).", "resource", "outcome")
	m.resTimeouts = counter("nexus_resource_ready_timeouts_total", "Waits that ended because a resource was not ready within ready_timeout_min.", "resource")
	m.laneSeconds = counter("nexus_lane_seconds_total", "Seconds the machine's lanes spent, by machine, lane (main, background: all slots together), class (busy, idle, down) and kind (the interval kind: for idle the reason, for down daemon_down). An interval is added when it ends; the time of an interval still open is not in it yet.", "machine", "lane", "class", "kind")
	m.energyJoules = counter("nexus_machine_energy_joules_total", "Energy the machine's counter counted between the readings the daemon took, in joules (needs usage.energy_probe). The background slots share the one counter.", "machine")
	m.diskRefusals = prometheus.NewCounter(prometheus.CounterOpts{Name: "nexus_disk_low_refusals_total", Help: "Steps not started because their volume would be left below its minimum free space."})
	m.reg.MustRegister(m.diskRefusals)
	m.restartSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "nexus_server_restart_seconds",
		Help: "Time from a restart of the model server until it answered.", Buckets: []float64{5, 10, 20, 30, 45, 60, 90, 120, 180, 240, 300, 420, 600, 900}})
	m.reg.MustRegister(m.restartSeconds)
	m.btrfsSharedRoot = prometheus.NewGauge(prometheus.GaugeOpts{Name: "nexus_storage_btrfs_shared_root",
		Help: "1 when drive quotas are on for a Btrfs filesystem shared with / or system snapshots (.snapshots), as checked at start; 0 otherwise."})
	m.reg.MustRegister(m.btrfsSharedRoot)
	m.reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	revision := version
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				revision = s.Value
			}
		}
	}
	build := prometheus.NewGauge(prometheus.GaugeOpts{Name: "nexus_build_info", Help: "The running build; the value is always 1.",
		ConstLabels: prometheus.Labels{"version": id(version, "unknown"), "revision": id(revision, "unknown")}})
	build.Set(1)
	m.reg.MustRegister(build)
	return m
}

// Register adds a collector of the embedding program to /metrics.
func (m *Metrics) Register(c prometheus.Collector) error { return m.reg.Register(c) }

// SetBtrfsSharedRoot sets nexus_storage_btrfs_shared_root.
func (m *Metrics) SetBtrfsSharedRoot(shared bool) { m.btrfsSharedRoot.Set(flag(shared)) }

// id returns s when it is id-like (the rule the span reader uses), else the fallback.
func id(s, fallback string) string {
	if domain.IDLike(s) {
		return s
	}
	return fallback
}

func (m *Metrics) JobFinished(outcome string) { m.jobs.WithLabelValues(id(outcome, "other")).Inc() }
func (m *Metrics) StepFinished(tool, outcome string) {
	m.steps.WithLabelValues(id(tool, "other"), id(outcome, "other")).Inc()
}
func (m *Metrics) SpanFinished(tool string) { m.spans.WithLabelValues(id(tool, "other")).Inc() }
func (m *Metrics) ServerRestart(outcome string, seconds float64) {
	m.restarts.WithLabelValues(id(outcome, "other")).Inc()
	if outcome == "ok" {
		m.restartSeconds.Observe(seconds)
	}
}

// ServerJournal counts one capture; any outcome but ok and truncated counts as error.
func (m *Metrics) ServerJournal(outcome string) {
	if outcome != "ok" && outcome != "truncated" {
		outcome = "error"
	}
	m.journals.WithLabelValues(outcome).Inc()
}

// LaneTime adds an ended ledger interval; the labels are the ledger's own names.
func (m *Metrics) LaneTime(machine, lane, class, kind string, seconds float64) {
	if seconds > 0 {
		m.laneSeconds.WithLabelValues(id(machine, "unknown"), id(lane, "other"), id(class, "other"), id(kind, "other")).Add(seconds)
	}
}

// EnergyCounted adds the counter's change, from microjoules to joules.
func (m *Metrics) EnergyCounted(machine string, microjoules uint64) {
	m.energyJoules.WithLabelValues(id(machine, "unknown")).Add(float64(microjoules) / 1e6)
}

// Reservation counts one ended reservation; an unknown end counts as other.
func (m *Metrics) Reservation(end string) { m.reservations.WithLabelValues(id(end, "other")).Inc() }
func (m *Metrics) DiskLowRefusal()        { m.diskRefusals.Inc() }

// ResourceWake counts a wake command run; an outcome other than ok counts as failed.
func (m *Metrics) ResourceWake(resource, outcome string) {
	m.resWakes.WithLabelValues(id(resource, "other"), outcomeOf(outcome)).Inc()
}

// ResourceKeepalive counts a keepalive run; an outcome other than ok counts as failed.
func (m *Metrics) ResourceKeepalive(resource, outcome string) {
	m.resKeepalives.WithLabelValues(id(resource, "other"), outcomeOf(outcome)).Inc()
}

// ResourceReadyTimeout counts a wait that ended by its timeout.
func (m *Metrics) ResourceReadyTimeout(resource string) {
	m.resTimeouts.WithLabelValues(id(resource, "other")).Inc()
}

func outcomeOf(s string) string {
	if s == "ok" {
		return "ok"
	}
	return "failed"
}
func (m *Metrics) GuardTrip(reason string) { m.guards.WithLabelValues(id(reason, "other")).Inc() }

// Notification counts one try to deliver a notification.
func (m *Metrics) Notification(outcome string) { m.notes.WithLabelValues(id(outcome, "other")).Inc() }

// LogEvents adds a job's log counts. The keys are "event:reason".
func (m *Metrics) LogEvents(counts map[string]int) {
	for key, n := range counts {
		event, reason, _ := strings.Cut(key, ":")
		if n <= 0 || !domain.IDLike(event) || (reason != "" && !domain.IDLike(reason)) {
			continue
		}
		m.logEvents.WithLabelValues(event, reason).Add(float64(n))
	}
}

// Handler serves /metrics: the counters, and the gauges read from src at each scrape.
func (m *Metrics) Handler(src Source) http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(&scrape{m: m, src: src})
	return promhttp.HandlerFor(prometheus.Gatherers{m.reg, reg}, promhttp.HandlerOpts{})
}

// scrape produces the gauges of one scrape. Series that are no longer true are simply not
// produced: nothing stays behind at 0.
type scrape struct {
	m   *Metrics
	src Source
}

// Describe sends nothing: the collector is unchecked, as its label sets come and go.
func (*scrape) Describe(chan<- *prometheus.Desc) {}

func gauge(ch chan<- prometheus.Metric, name, help string, value float64, labels ...string) {
	names, values := make([]string, 0, len(labels)/2), make([]string, 0, len(labels)/2)
	for i := 0; i+1 < len(labels); i += 2 {
		names, values = append(names, labels[i]), append(values, labels[i+1])
	}
	ch <- prometheus.MustNewConstMetric(prometheus.NewDesc(name, help, names, nil), prometheus.GaugeValue, value, values...)
}

func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

const gib = 1 << 30

// jobLabel is the label that carries a nexus job's id. It is not "job": Prometheus
// gives every scraped series a "job" label of its own (the scrape job's name) and would
// rename ours to "exported_job".
const jobLabel = "job_id"

// stalledGauge is 1 while a running step's progress is flagged stalled (limits.stall_minutes)
// and 0 while it moves. Produced only for a step whose tool reports progress.
func stalledGauge(ch chan<- prometheus.Metric, jobID string, rec domain.StepResult) {
	if rec.Progress == nil || rec.Outcome != domain.OutcomeRunning || !domain.ValidID(jobID) || !domain.IDLike(rec.Name) {
		return
	}
	gauge(ch, "nexus_step_stalled", "1 while the running step's progress has not moved for limits.stall_minutes; 0 while it moves. Absent when the step reports no progress.",
		flag(rec.StalledSince != nil && !rec.StalledSince.IsZero()), jobLabel, jobID, "step", rec.Name)
}

func (s *scrape) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := s.src.Queue(ctx)
	if err != nil {
		gauge(ch, "nexus_up", "1 when the queue's state could be read for this scrape.", 0)
		return
	}
	gauge(ch, "nexus_up", "1 when the queue's state could be read for this scrape.", 1)

	// the queue
	running := q.Counts[domain.JobInstalling.String()] + q.Counts[domain.JobRunning.String()] + q.Counts[domain.JobCollecting.String()] + q.Counts[domain.JobRestoring.String()]
	for state, n := range map[string]int{"pending": q.Counts[domain.JobPending.String()], "running": running, "paused": q.Counts[domain.JobPaused.String()]} {
		gauge(ch, "nexus_queue_jobs", "Jobs in the queue, by state: pending, running, paused.", float64(n), "state", state)
	}
	gauge(ch, "nexus_queue_paused", "1 while the queue is paused.", flag(q.Paused))
	gauge(ch, "nexus_queue_halted", "1 while the runner is halted after a fatal error.", flag(q.Halted != ""))
	if q.Run != nil {
		gauge(ch, "nexus_queue_run_fraction", "How far this run of the queue is, 0 to 1. Absent when the queue has no work.", q.Run.Fraction)
		if q.Run.EtaSeconds != nil {
			gauge(ch, "nexus_queue_eta_seconds", "Seconds until the queue is empty. Absent when there is no estimate.", *q.Run.EtaSeconds)
		}
	}
	gauge(ch, "nexus_notifications_pending", "Notifications queued and not yet delivered.", float64(q.NotificationsWaiting))
	if q.MemAvailableGiB != nil {
		gauge(ch, "nexus_mem_available_bytes", "Available memory on the test machine as the guard last read it. Absent while no step runs.", *q.MemAvailableGiB*gib)
	}

	// the disks, when disk.volumes or disk.model_roots is set
	if d, err := s.src.Disk(ctx); err == nil && d != nil && d.Enabled {
		for _, v := range d.Volumes {
			if !domain.IDLike(v.Name) {
				continue
			}
			if v.Status != domain.VolumeUnknown {
				mounted := 1.0
				if v.Status == domain.VolumeNotMounted {
					mounted = 0
				}
				gauge(ch, "nexus_disk_mounted", "1 when a watched volume (disk.volumes) is a mount point, 0 when it is not mounted.", mounted, "volume", v.Name)
			}
			if v.Status != domain.VolumeUnknown && v.Status != domain.VolumeNotMounted {
				gauge(ch, "nexus_disk_free_bytes", "Free space of a watched volume (disk.volumes) as last read. Absent while the volume is not mounted.", float64(v.FreeBytes), "volume", v.Name)
			}
		}
		for _, r := range d.Roots {
			if r.Error == "" && !r.NotMounted && d.Scan.At != nil && domain.IDLike(r.Name) {
				gauge(ch, "nexus_disk_partials_bytes", "Bytes of unfinished downloads (*.incomplete files) under a model root, as of the last scan.", float64(r.Partials.Bytes), "root", r.Name)
			}
		}
		if d.Scan.At != nil {
			gauge(ch, "nexus_disk_scan_seconds", "How long the last full scan of the model roots took.", d.Scan.Seconds)
		}
	}

	// the resources, when the configuration has any: ready (0 or 1, absent while not yet
	// looked at) and the jobs that wait for each
	for _, r := range q.Resources {
		if !domain.ValidResourceName(r.Name) {
			continue
		}
		if r.State != domain.ResourceUnknown {
			gauge(ch, "nexus_resource_ready", "1 when a resource (resources) was ready at its last check, 0 when it was not. Absent before the first check.", flag(r.State == domain.ResourceReady), "resource", r.Name)
		}
		gauge(ch, "nexus_resource_waiting_jobs", "Jobs that wait for a resource: starting, or yielded until it is back.", float64(len(r.Waiting)), "resource", r.Name)
	}

	// the GPU clocks, when gpu_clocks.driver is set and usable
	if g := q.GPUClocks; g != nil && g.Available {
		gauge(ch, "nexus_gpu_clocks_applied", "1 while nexus has a GPU clock setting applied that is not the baseline; 0 otherwise.", flag(g.Pinned))
		if g.Sampling {
			for _, d := range sortedDomains(g.Clocks) {
				gauge(ch, "nexus_gpu_clock_mhz", "The GPU clock of a domain (the device's own clock names) as last sampled, in MHz. Absent while no step is sampled.", float64(g.Clocks[d]), "domain", d)
			}
		}
	}

	// the builds and the memory claims, when the configuration has them
	if q.BuildSlots > 0 {
		gauge(ch, "nexus_builds", "Build jobs, by state: running, pending.", float64(len(q.Builds)), "state", "running")
		gauge(ch, "nexus_builds", "Build jobs, by state: running, pending.", float64(q.BuildsPending), "state", "pending")
		held := "none"
		switch {
		case strings.HasPrefix(q.BuildsHeld, "quiet job"):
			held = "quiet"
		case q.BuildsHeld == "memory":
			held = "memory"
		case strings.HasPrefix(q.BuildsHeld, "main job"):
			held = "main_memory"
		}
		gauge(ch, "nexus_builds_held", "1 while the build lane holds its pending builds, by why: quiet (a quiet job), memory (the next build's claim does not fit), main_memory (a main job needs the memory); none is 1 when nothing holds them.", 1, "reason", held)
	}
	if m := q.Memory; m != nil {
		for what, v := range map[string]float64{"main": m.MainGiB, "builds": m.BuildsGiB, "kept_workspaces": m.KeptGiB, "reserved": m.ReservedGiB, "free": m.FreeGiB} {
			gauge(ch, "nexus_memory_claimed_bytes", "The machine's memory as the claims see it, by what: main (the main lane's claim), builds, kept_workspaces, reserved (memory.reserved_gib), free (usable less the claims).", v*gib, "what", what)
		}
		gauge(ch, "nexus_memory_capacity_bytes", "memory.capacity_gib.", m.CapacityGiB*gib)
	}

	// what is installed
	kind, state := id(q.Installed, "unknown"), ""
	if q.Installed == "state" {
		state = id(q.InstalledState, "")
	}
	gauge(ch, "nexus_installed_info", "The model server configuration that is installed: kind is baseline, variant, state or foreign. Always 1.", 1,
		"kind", kind, "state", state, "sha", id(q.UnitSHA, ""))

	// a background job that works now: its stall state (its other series are the main job's)
	for _, bg := range q.Background {
		if d, err := s.src.Get(ctx, bg.ID); err == nil && len(d.Run.Steps) > 0 {
			for _, rec := range d.Run.Steps {
				if rec.Outcome == domain.OutcomeRunning {
					stalledGauge(ch, d.ID, rec)
				}
			}
		}
	}

	// the running job: the join keys
	if q.CurrentJob != "" {
		if d, err := s.src.Get(ctx, q.CurrentJob); err == nil {
			s.job(ch, d.Job, q, false)
			s.m.saw(d.ID)
			return
		}
	}
	// A job that started and ended between two scrapes was never seen running. Its series
	// are produced once more, for a short time, so that one sample carries its labels.
	if jobs, _, err := s.src.List(ctx, domain.JobFilter{States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}, Limit: 1}); err == nil && len(jobs) == 1 {
		last := jobs[0]
		if last.FinishedAt != nil && last.StartedAt != nil && s.m.now().Sub(*last.FinishedAt) < Grace && last.StartedAt.After(s.m.started) && !s.m.seen(last.ID) {
			s.job(ch, last, q, true)
		}
	}
}

// saw notes that a scrape saw a job running.
func (m *Metrics) saw(job string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sampled[job] {
		return
	}
	m.sampled[job] = true
	m.order = append(m.order, job)
	if len(m.order) > 64 {
		delete(m.sampled, m.order[0])
		m.order = m.order[1:]
	}
}

func (m *Metrics) seen(job string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sampled[job]
}

// job produces the series that carry a job's labels. ended: the job is over and is shown
// once more because no scrape saw it running; its last step stands for the current one.
func (s *scrape) job(ch chan<- prometheus.Metric, job *domain.Job, q *domain.QueueState, ended bool) {
	if !domain.ValidID(job.ID) {
		return
	}
	cur := -1
	for i, rec := range job.Run.Steps {
		if rec.Outcome == domain.OutcomeRunning || (ended && rec.StartedAt != nil) {
			cur = i
		}
	}
	step, tool, sub, index := "", "", "", ""
	if cur >= 0 && cur < len(job.Spec.Steps) {
		rec := job.Run.Steps[cur]
		step, tool, index = id(rec.Name, ""), id(rec.Tool, ""), strconv.Itoa(cur+1)
		if args := job.Spec.Steps[cur].Args; len(args) > 0 {
			sub = id(args[0], "")
		}
	}
	kind := "variant"
	if job.Spec.Server.Baseline {
		kind = "baseline"
	}
	if job.Spec.Server.Stopped {
		kind = "stopped"
	}
	image := ""
	if domain.ValidImageID(job.Run.ImageID) {
		image = job.Run.ImageID[:12]
	}
	sha := job.Run.ServerSHA
	if len(sha) > 12 {
		sha = sha[:12]
	}
	gauge(ch, "nexus_job_running_info", "The job that is running, with its current step. Present only while a job runs; always 1. Join other metrics with it.", 1,
		jobLabel, job.ID, "owner", id(job.Owner, ""), "step", step, "step_index", index, "tool", tool, "subcommand", sub, "server_sha", id(sha, ""), "server_kind", kind, "image", image)
	if job.StartedAt != nil {
		gauge(ch, "nexus_job_started_timestamp_seconds", "When the running job started (Unix time).", float64(job.StartedAt.UnixNano())/1e9, jobLabel, job.ID)
	}
	if !ended && q.Progress != nil && q.Progress.Fraction != nil {
		gauge(ch, "nexus_job_fraction", "How far the running job is, 0 to 1. Absent when its tool does not say.", *q.Progress.Fraction, jobLabel, job.ID)
	}
	if job.Spec.Guards.MinMemAvailableGiB > 0 {
		gauge(ch, "nexus_guard_min_mem_available_bytes", "The running job's memory guard: a step is stopped when available memory falls below this.",
			job.Spec.Guards.MinMemAvailableGiB*gib, jobLabel, job.ID)
	}
	if job.Run.EngineMinMemSeenGiB != nil {
		gauge(ch, "nexus_engine_start_min_mem_available_bytes", "The least available memory seen while the job's engine started.", *job.Run.EngineMinMemSeenGiB*gib, jobLabel, job.ID)
	}
	if cur < 0 || step == "" {
		return
	}
	rec := job.Run.Steps[cur]
	if rec.StartedAt != nil {
		gauge(ch, "nexus_step_started_timestamp_seconds", "When the current step started (Unix time).", float64(rec.StartedAt.UnixNano())/1e9, jobLabel, job.ID, "step", step)
	}
	if rec.MinMemSeenGiB != nil {
		gauge(ch, "nexus_step_min_mem_available_bytes", "The least available memory seen during the current step.", *rec.MinMemSeenGiB*gib, jobLabel, job.ID, "step", step)
	}
	if p := rec.Progress; p != nil {
		gauge(ch, "nexus_step_progress_done", "Units of work the current step's tool has finished.", float64(p.Done), jobLabel, job.ID, "step", step)
		gauge(ch, "nexus_step_progress_total", "Units of work the current step's tool plans.", float64(p.Total), jobLabel, job.ID, "step", step)
		stalledGauge(ch, job.ID, rec)
		if !ended && domain.ValidSpanName(p.Current) {
			gauge(ch, "nexus_span_running_info", "The unit of work in progress, from the tool's progress file. Present only while known; always 1.", 1,
				jobLabel, job.ID, "step", step, "span", p.Current)
		}
	}
}

func sortedDomains(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
