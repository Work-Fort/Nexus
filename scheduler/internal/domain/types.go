// Package domain holds nexus's core types, rules and port interfaces. It has no
// infrastructure dependencies.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// JobSpec is the job document a client submits (JSON).
// Lanes a job can run in. The main lane runs one job at a time with the model server; the
// background lane runs jobs that never touch the server (downloads, model moves) beside it.
const (
	LaneMain       = "main"
	LaneBackground = "background"
)

// LaneName returns the lane of a job document: "background" or "build" when it says so, else
// "main" (a job without a lane, or with "main", is a main job).
func (s JobSpec) LaneName() string {
	if s.Place != nil {
		return LaneCluster
	}
	switch s.Lane {
	case LaneBackground, LaneBuild:
		return s.Lane
	}
	return LaneMain
}

type JobSpec struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`
	Priority int    `json:"priority"`
	// Lane is "main" (the default, left out) or "background". See LaneName.
	Lane string `json:"lane,omitempty"`
	// Kind is what the job's machine time counts as in the usage reports; it overrides the
	// kind of every tool in the job. Empty: each step counts as its tool's kind.
	Kind  string `json:"kind,omitempty"`
	Notes string `json:"notes,omitempty"`
	// Labels: free key=value pairs for the submitter's bookkeeping; the job list and webhook
	// subscriptions select by them (see job_labels.go). They stay on a requeued job.
	Labels map[string]string `json:"labels,omitempty"`
	Server ServerSpec        `json:"server"`
	// EngineState records the engine state the job's server block was filled from, with the
	// overrides the job put on top. Server holds the resolved settings.
	EngineState *EngineStateRef `json:"engine_state,omitempty"`
	Steps       []Step          `json:"steps"`
	Guards      Guards          `json:"guards"`
	Notify      Notify          `json:"notify"`
	// GPUClocks pins the GPU's clocks for every step of the job (a step's own setting
	// replaces it); GPUSettleS overrides gpu_clocks.settle_seconds. Main lane only.
	GPUClocks  *GPUClockSetting `json:"gpu_clocks,omitempty"`
	GPUSettleS *int             `json:"gpu_settle_s,omitempty"`
	// Lease marks the job as a peer's lease on this machine's main lane (see worker.go): the
	// worker engine runs until the lease is released or stops being renewed. It has no steps.
	Lease *LeaseSpec `json:"lease,omitempty"`
	// StartWhen: a CEL expression the queue evaluates for the job while it is pending; the
	// job is passed over (it waits) until it gives true. See gates.go.
	StartWhen string `json:"start_when,omitempty"`
	// StartAfter: ids of jobs this one waits for; it runs only after all are done, and ends
	// cancelled (dependency_failed) when one of them fails or is cancelled. See dependency.go.
	StartAfter []string `json:"start_after,omitempty"`
	// Build: a build job's build block (lane "build"); see build.go.
	Build *BuildSpec `json:"build,omitempty"`
	// OutputSink: where the build's declared outputs are uploaded before it ends done (see
	// output_sink.go). Build jobs only.
	OutputSink *OutputSink `json:"output_sink,omitempty"`
	// Quiet: no build runs while the job runs; it waits for running builds to end and new
	// builds wait for it (benchmarks that builds beside them would skew).
	Quiet bool `json:"quiet,omitempty"`
	// Place: on a cluster head, a job of its cluster queue (lane "cluster"), placed on a
	// member when one can start it. PlacedBy: on a member, the head and head job that placed
	// this one. See cluster.go.
	Place    *PlaceSpec `json:"place,omitempty"`
	PlacedBy *PlacedBy  `json:"placed_by,omitempty"`
	// DeviceClasses and Capabilities are the hardware device classes ("gpu", "npu", "rdma")
	// and kernel/runtime capabilities required by the job on its executing host.
	DeviceClasses []rootdomain.DeviceClass `json:"device_classes,omitempty"`
	Capabilities  []string                 `json:"capabilities,omitempty"`
	Tolerations   []Toleration             `json:"tolerations,omitempty"`
	// ClusterJob: on a cluster head, a job that needs every member (place: {"cluster": true}):
	// it runs in the head's main lane once the head holds every member (README, "Cluster: a
	// head and members"). It is quiet.
	ClusterJob bool `json:"cluster_job,omitempty"`
	// ClusterMachines: how many machines the cluster job needs, the head included
	// (place.machines); 0: every member. The head holds the members best linked to it.
	ClusterMachines int `json:"cluster_machines,omitempty"`
	// Principal is the agent the job runs for: the lessee of its remote device leases, sent
	// to the authorizer.
	Principal string `json:"principal,omitempty"`
	// HiveProjectID is the verified Hive project the job is bound to (SubmitJobRequest
	// hive_project_id). Nexus never infers it from owner, labels or principal; it never changes.
	HiveProjectID string `json:"hive_project_id,omitempty"`
	// RemoteDevices are leased to the job when it is submitted and released when it ends;
	// each endpoint reaches its steps as NEXUS_DEVICE_<KIND>. Main and background jobs only.
	RemoteDevices []rootdomain.RemoteDeviceSelector `json:"remote_devices,omitempty"`
}

// ServerSpec is the server configuration a job wants: the baseline unit, or edits to it.
// A job never supplies a whole unit.
type ServerSpec struct {
	Baseline bool
	// Any: a background job's server block. The job does not change the model server, does
	// not restart it and does not check it; "any" is the only server a background job may name.
	Any bool
	// Stopped: the model server is stopped while the job runs (a build that needs the
	// machine's memory and cores). The unit is the baseline unit.
	Stopped  bool
	ImageTag string
	// ImageName is set for a locally built tag: the local repository the tag lives
	// under. It comes from the daemon's configuration, never from a job. Such an image
	// is never pulled.
	ImageName string
	Flags     map[string]FlagEdit
	Volumes   map[string]string // host path under the home directory -> container path[:ro]
	// Service holds settings for the unit's [Service] section (MemorySwapMax=0, say);
	// only allowlisted keys, each with a checked value.
	Service map[string]string
	// Environment sets variables of the unit's [Container] section (NAME=VALUE lines). A
	// null edit (FlagEdit.Remove) removes the baseline's variable. Only the names in
	// limits.environment_names; values are plain strings (see parseEnvironment).
	Environment map[string]FlagEdit
	// Companions says what to do with other units that belong to the model server while
	// this configuration is installed: "stop" or "keep". Only allowlisted unit names.
	Companions map[string]string
	// Engine names another model server for the job (see engine.go): "" is the baseline's
	// server. The baseline server is stopped while the job runs and the engine runs as a
	// transient unit. ImageTag, ImageName and Flags then describe the engine's image and
	// its flags; MemoryGiB limits the engine's container (0: no limit).
	Engine    string
	MemoryGiB int
	// Env: for an engine configured by environment variables, the variables the job sets
	// (instead of Flags). ModelsDir: for an engine that mounts one directory, the directory
	// of the model under the models root (instead of the whole root).
	Env map[string]string
	// Config: for an engine that reads a config file, the job's settings as a nested object
	// (string, bool, int64 and float64 leaves), merged over the engine's config_base.
	Config    map[string]any
	ModelsDir string
	// Worker: for an engine that has a worker part on another machine (see worker.go), the
	// worker's image tag and flags.
	Worker *WorkerSpec
}

// EngineConfigRecord is the config file an engine ran with: where it is in the container, its
// format, the sha256 of the text and the text.
type EngineConfigRecord struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	SHA256 string `json:"sha256"`
	Text   string `json:"text"`
}

// EngineConfigRecordOf renders the engine's config file for a spec; nil for an engine that
// reads none.
func EngineConfigRecordOf(e *EngineSettings, s ServerSpec) *EngineConfigRecord {
	if e == nil || !e.TakesConfigFile() {
		return nil
	}
	text := EngineConfigText(e, s)
	return &EngineConfigRecord{Path: e.ConfigFile.ContainerPath, Format: e.ConfigFile.Format, SHA256: EngineConfigSHA(text), Text: text}
}

// FlagEdit is one edit to a flag of the "gufo serve" line.
type FlagEdit struct {
	Remove bool   // JSON null
	Bare   bool   // JSON true: a flag without a value
	Value  string // JSON string or integer
}

func (f FlagEdit) MarshalJSON() ([]byte, error) {
	switch {
	case f.Remove:
		return []byte("null"), nil
	case f.Bare:
		return []byte("true"), nil
	}
	return json.Marshal(f.Value)
}

func (s ServerSpec) MarshalJSON() ([]byte, error) {
	if s.Any {
		return []byte(`"any"`), nil
	}
	if s.Stopped {
		return []byte(`"stopped"`), nil
	}
	if s.Baseline {
		return []byte(`"baseline"`), nil
	}
	out := map[string]any{}
	if s.Engine != "" {
		out["engine"] = s.Engine
	}
	if s.MemoryGiB > 0 {
		out["memory_gib"] = s.MemoryGiB
	}
	if s.ImageTag != "" {
		out["image_tag"] = s.ImageTag
	}
	if s.ImageName != "" {
		out["image_name"] = s.ImageName
	}
	if len(s.Flags) > 0 {
		out["flags"] = s.Flags
	}
	if len(s.Env) > 0 {
		out["env"] = s.Env
	}
	if len(s.Config) > 0 {
		out["config"] = s.Config
	}
	if s.ModelsDir != "" {
		out["models_dir"] = s.ModelsDir
	}
	if s.Worker != nil {
		out["worker"] = s.Worker
	}
	if len(s.Volumes) > 0 {
		out["volumes"] = s.Volumes
	}
	if len(s.Service) > 0 {
		out["service"] = s.Service
	}
	if len(s.Environment) > 0 {
		out["environment"] = s.Environment
	}
	if stop := s.StoppedCompanions(); len(stop) > 0 {
		// "keep" is the default and is left out, so that it does not change the identity
		c := map[string]string{}
		for _, name := range stop {
			c[name] = CompanionStop
		}
		out["companions"] = c
	}
	if len(out) == 0 {
		return []byte(`"baseline"`), nil // nothing differs from the baseline
	}
	return json.Marshal(out)
}

// UnmarshalJSON decodes a stored server block. Reading never applies policy: a block that
// was valid when it was accepted must stay readable after the configuration, the allowed
// flags or the rules changed. Submissions are checked by parseServer with the policy.
func (s *ServerSpec) UnmarshalJSON(b []byte) error {
	spec, problems := parseServer(b, nil)
	if len(problems) == 0 {
		*s = spec
		return nil
	}
	var raw struct {
		Engine      string              `json:"engine"`
		MemoryGiB   int                 `json:"memory_gib"`
		ImageTag    string              `json:"image_tag"`
		ImageName   string              `json:"image_name"`
		Flags       map[string]FlagEdit `json:"flags"`
		Env         map[string]string   `json:"env"`
		Config      map[string]any      `json:"config"`
		ModelsDir   string              `json:"models_dir"`
		Worker      *WorkerSpec         `json:"worker"`
		Volumes     map[string]string   `json:"volumes"`
		Service     map[string]string   `json:"service"`
		Environment map[string]FlagEdit `json:"environment"`
		Companions  map[string]string   `json:"companions"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return &ValidationError{Problems: problems} // not a server block at all
	}
	*s = ServerSpec{Engine: raw.Engine, MemoryGiB: raw.MemoryGiB, ImageTag: raw.ImageTag,
		ImageName: raw.ImageName, Flags: raw.Flags, Env: raw.Env, Config: raw.Config,
		ModelsDir: raw.ModelsDir, Worker: raw.Worker, Volumes: raw.Volumes, Service: raw.Service,
		Environment: raw.Environment, Companions: raw.Companions}
	return nil
}

// UnmarshalJSON reads a flag edit without policy: null, true, an integer or a string.
func (f *FlagEdit) UnmarshalJSON(b []byte) error {
	if e, ok := parseFlagValue(b); ok {
		*f = e
		return nil
	}
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*f = FlagEdit{Value: v}
	return nil
}

// Key identifies a server configuration: equal keys mean the same rendered unit.
func (s ServerSpec) Key() string {
	b, _ := json.Marshal(s) // maps marshal with sorted keys
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// What a configuration does with a companion unit.
const (
	CompanionStop = "stop"
	CompanionKeep = "keep"
)

// StoppedCompanions returns the companion units this configuration wants stopped, sorted.
func (s ServerSpec) StoppedCompanions() []string {
	var out []string
	for name, what := range s.Companions {
		if what == CompanionStop {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// SortedFlags returns the flag names in a fixed order.
func (s ServerSpec) SortedFlags() []string {
	names := make([]string, 0, len(s.Flags))
	for k := range s.Flags {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Step is one experiment invocation: an allowlisted tool and its arguments.
type Step struct {
	Tool       string   `json:"tool"`
	Args       []string `json:"args"`
	TimeoutMin float64  `json:"timeout_min,omitempty"`
	// StallFailMin: a step whose progress has not moved for this many minutes, once it is
	// flagged stalled (limits.stall_minutes), is stopped with outcome "stalled". 0: never.
	StallFailMin float64 `json:"stall_fail_min,omitempty"`
	// GPUClocks is the GPU clock setting of this step; it replaces the job's entirely.
	GPUClocks *GPUClockSetting `json:"gpu_clocks,omitempty"`
	// Disk declares how much the step will write to a volume; the step does not start
	// when that would leave the volume below its minimum free space.
	Disk *StepDisk `json:"disk,omitempty"`
	// SkipWhen: a CEL expression evaluated before the step starts; true skips the step (it
	// counts as passed). PassWhen: evaluated when the tool exited 0; false fails the step
	// with the code pass_when_false. See gates.go.
	SkipWhen string `json:"skip_when,omitempty"`
	PassWhen string `json:"pass_when,omitempty"`
}

// Guards stop a step when the test machine runs low on memory or time runs out.
type Guards struct {
	MinMemAvailableGiB float64 `json:"min_mem_available_gib"`
	StepTimeoutMin     float64 `json:"step_timeout_min"`
	JobTimeoutMin      float64 `json:"job_timeout_min"`
}

// Notify says where results are posted and whether each span is posted.
type Notify struct {
	Topic string `json:"topic"`
	Spans bool   `json:"spans"`
}

// Job is a submitted job with its state and what the runner recorded.
type Job struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`
	Priority int    `json:"priority"`
	Position int    `json:"position"` // order within a priority level; 0 until the job is moved
	Attempt  int    `json:"attempt"`  // 1, or more for a requeued job
	RetryOf  string `json:"retry_of,omitempty"`
	// SubmittedBy is the authenticated identity that submitted the job (CanonicalPrincipal:
	// "<auth method>:<identity>", so identities of different methods never collide), recorded by the daemon
	// and never taken from the job document. Empty for a job submitted without authentication
	// and for jobs stored before it was recorded: only admins may read those when a policy is
	// in force. Requeues keep it.
	SubmittedBy     string     `json:"submitted_by,omitempty"`
	// HiveProjectID is the job's verified, immutable Hive project (Spec.HiveProjectID, kept
	// across requeues). Empty for jobs without a project and for every job stored before it.
	HiveProjectID string `json:"hive_project_id,omitempty"`
	State           JobState   `json:"state"`
	ServerKey       string     `json:"server_key"`
	Error           string     `json:"error,omitempty"`
	CancelRequested bool       `json:"cancel_requested,omitempty"`
	SubmittedAt     time.Time  `json:"submitted_at"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
	Spec            JobSpec    `json:"spec"`
	Run             RunRecord  `json:"run"`
	// WaitingFor and WaitingSince: the resource the job waits for now, and since when. They
	// are read from the run record (see SyncWaiting).
	WaitingFor   string     `json:"waiting_for,omitempty"`
	WaitingSince *time.Time `json:"waiting_since,omitempty"`
	// StartWait: why a pending job with a start_when has not started, as the queue last
	// looked. Not stored: the daemon sets it on what it returns, and the queue looks again.
	StartWait *StartWait `json:"start_wait,omitempty"`
	// Hold: why a pending job waits for memory or for a quiet job or the builds, as the queue
	// last looked (numbers and ids only). Not stored.
	Hold string `json:"hold,omitempty"`
	// Dependencies and DependencyWait: the jobs of spec.start_after with the state of each,
	// and, while this job is pending and one is not done, a sentence naming the ones it waits
	// for. Not stored: the daemon sets them on what it returns.
	Dependencies   []Dependency `json:"dependencies,omitempty"`
	DependencyWait string       `json:"dependency_wait,omitempty"`
}

// SyncWaiting (a function, not a method: JobDetail embeds a Job, and the API schema cannot be made for an embedded type with methods) copies the run record's wait into the job's own fields.
func SyncWaiting(j *Job) { j.WaitingFor, j.WaitingSince = j.Run.WaitingFor, j.Run.WaitingSince }

// RunRecord is what the runner learned while running a job.
type RunRecord struct {
	// Cluster: on a head, where a job of its cluster queue was placed and its state there.
	Cluster *ClusterRun `json:"cluster,omitempty"`
	// Hold: a cluster job's holds on the members (the drain, then the holds), kept by the
	// head's cluster loop.
	Hold *ClusterHold `json:"hold,omitempty"`
	// Evicted: on a member, a cluster job's hold says which kept workspaces it removed when it
	// took the machine ("evicted 3 workspaces, 41 GiB, for cluster job HEAD/X").
	Evicted string `json:"evicted,omitempty"`
	// Build: what a build job's run did (its workspace, commit and artifacts); see build.go.
	Build       *BuildRun `json:"build,omitempty"`
	ServerSHA   string    `json:"server_sha,omitempty"`
	ServerFlags string    `json:"server_flags,omitempty"`
	Restarted   bool      `json:"restarted"`
	// ImageID is the id (sha256, 64 hexadecimal digits) of the image the model server was
	// started from for this job, as the machine's image store had it under the unit's
	// tag. ImageRebuilt: the unit was installed already, but its tag named another image
	// than the one the server was started from, so the server was restarted.
	ImageID      string `json:"image_id,omitempty"`
	ImageRebuilt bool   `json:"image_rebuilt,omitempty"`
	// Engine is the model-server engine the job ran on instead of the baseline's server
	// (empty for the baseline's), EngineImage its image reference (name:tag); ImageID is
	// then the id of that image.
	Engine      string `json:"engine,omitempty"`
	EngineImage string `json:"engine_image,omitempty"`
	// ServedModels: the model ids the engine said it serves (GET /v1/models) once it
	// answered its health; ServedModelsNote says why they could not be read (a warning, not
	// a failure). EngineMounts: the mounts the engine's container had, without host paths.
	ServedModels []string `json:"served_models,omitempty"`
	// EngineMinMemSeenGiB: the least available memory seen while the engine started (the
	// memory guard watches the start too).
	EngineMinMemSeenGiB *float64      `json:"engine_min_mem_seen_gib,omitempty"`
	ServedModelsNote    string        `json:"served_models_note,omitempty"`
	EngineMounts        []EngineMount `json:"engine_mounts,omitempty"`
	// EngineConfig: for an engine that reads a config file, the file the job's engine was
	// given (the rendered text, as the container saw it).
	EngineConfig *EngineConfigRecord `json:"engine_config,omitempty"`
	// EngineContainer is the name of the container the engine ran in; EngineStop says how
	// it ended (StopClean, StopStopped, StopForced or StopFailed).
	EngineContainer string `json:"engine_container,omitempty"`
	EngineStop      string `json:"engine_stop,omitempty"`
	// ServerStopped: the job ran with the model server stopped.
	ServerStopped bool `json:"server_stopped,omitempty"`
	// RestartSeconds: how long installing the unit and restarting the server took.
	RestartSeconds float64 `json:"restart_seconds,omitempty"`
	// StoppedCompanions are the companion units that were stopped for this job.
	StoppedCompanions []string       `json:"stopped_companions,omitempty"`
	Since             string         `json:"since,omitempty"`      // test machine time the journal window starts
	Configured        string         `json:"configured,omitempty"` // key=value tokens of the server's event=configured line
	Props             *Props         `json:"props,omitempty"`
	Steps             []StepResult   `json:"steps,omitempty"`
	Journal           *JournalCounts `json:"journal,omitempty"`
	// ServerJournal records the saved journal of the model server for the job's window.
	ServerJournal *ServerJournalRecord `json:"server_journal,omitempty"`
	Results       string               `json:"results,omitempty"`
	Resumes       int                  `json:"resumes,omitempty"`
	// Pause describes the pause of a paused job.
	Pause *PauseInfo `json:"pause,omitempty"`
	// Yields counts the times a tool's exit status (yield_exits) parked this job. More than
	// limits.max_tool_yields of them fail the step with yield_limit.
	Yields int    `json:"yields,omitempty"`
	Final  string `json:"final,omitempty"` // the end state decided before the restore
	// RanSeconds is the job's running time so far: its server's install and the time its
	// steps ran. The job's time limit (guards.job_timeout_min) counts this, not the time it
	// was paused, yielded or waiting, and it is kept across daemon restarts. It is added to
	// when a step or the install ends.
	RanSeconds float64 `json:"ran_seconds,omitempty"`
	// ErrorDetail says why the job ended with its error code, where the code alone does
	// not say it: a time limit names the running time used and the time not counted.
	ErrorDetail string `json:"error_detail,omitempty"`
	// SinkReceipt: the output sink's receipt (Proto workfort.nexus.v1.OutputSinkReceipt),
	// kept once the sink accepted the job's outputs.
	SinkReceipt *OutputSinkReceipt `json:"sink_receipt,omitempty"`
	// WaitingFor and WaitingSince: the resource the job waits for now (before a step, or
	// after its tool said the resource went away) and since when. ResourceWaits records
	// the waits that ended. The time waited is not running time.
	WaitingFor    string         `json:"waiting_for,omitempty"`
	WaitingSince  *time.Time     `json:"waiting_since,omitempty"`
	ResourceWaits []ResourceWait `json:"resource_waits,omitempty"`
	// Worker: the lease this job holds on a peer's main lane for its worker (see worker.go).
	Worker *WorkerRun `json:"worker,omitempty"`
	// Staging: set while the job's models are prepared before its server starts (see
	// tier.go). Moves: the models moved for this job, by retiring or staging.
	Staging *Staging    `json:"staging,omitempty"`
	Moves   []ModelMove `json:"moves,omitempty"`
}

// Step outcomes.
const (
	OutcomeRunning   = "running"
	OutcomeOK        = "ok"
	OutcomeFailed    = "failed"
	OutcomeGuard     = "guard"
	OutcomeGuardRead = "guard_unreadable"
	OutcomeTimeout   = "timeout"
	// OutcomeStalled: the tool reported progress, then stopped moving for stall_fail_min.
	OutcomeStalled     = "stalled"
	OutcomeCancelled   = "cancelled"
	OutcomeSkipped     = "skipped"
	OutcomeSpawnFailed = "spawn_failed"
	OutcomeInterrupted = "interrupted"
	// OutcomePaused: the step was stopped by a pause of its job; it runs again on resume.
	OutcomePaused = "paused"
	// OutcomeYielded: the tool exited with a status listed in its yield_exits ("run me again
	// when the host is back") and no pause was asked for. The step runs again, with the same
	// output directory, when its job is resumed.
	OutcomeYielded = "yielded"
)

// YieldToolExit is the reason of a yield caused by a tool's exit status.
const YieldToolExit = "tool_exit"

// StepResult is one step's outcome.
type StepResult struct {
	Name    string `json:"name"`
	Tool    string `json:"tool"`
	Outcome string `json:"outcome,omitempty"`
	Exit    *int   `json:"exit,omitempty"`
	PID     int    `json:"pid,omitempty"`
	// Unit and StatusFile find the step again after a daemon restart (see StepHandle).
	Unit       string `json:"unit,omitempty"`
	StatusFile string `json:"status_file,omitempty"`
	// Container is the Podman container a build step's synthesized "podman run" starts; a
	// daemon that finds the step gone after a restart removes it.
	Container string `json:"container,omitempty"`
	// Resumes counts the times the step was run again after a pause of its job.
	Resumes int `json:"resumes,omitempty"`
	// YieldReason and YieldExit: why the step yielded (tool_exit) and the exit status that
	// did it. They stay on the record after the step has run again.
	YieldReason string `json:"yield_reason,omitempty"`
	YieldExit   int    `json:"yield_exit,omitempty"`
	// YieldResource: the resource whose yield_exits held the exit status. The queue then
	// wakes it and puts the job back in line by itself.
	YieldResource string `json:"yield_resource,omitempty"`
	// Attached counts the times a restarted daemon took this step over while it ran.
	Attached      int        `json:"attached,omitempty"`
	Out           string     `json:"out,omitempty"`
	Log           string     `json:"log,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	MinMemSeenGiB *float64   `json:"min_mem_seen_gib,omitempty"`
	Spans         int        `json:"spans"`
	// Progress is what the tool reported in its progress file, when it writes one.
	Progress *StepProgress `json:"progress,omitempty"`
	// ProgressSeen: the tool has reported progress for this step, now or in an earlier
	// attempt of it (before a pause).
	ProgressSeen bool `json:"progress_seen,omitempty"`
	// PauseAsked: when the pause request file was written for this step (a tool that
	// pauses by file). PauseForced: the tool did not exit within its pause_wait and the
	// step was stopped by signal.
	PauseAsked  *time.Time `json:"pause_asked,omitempty"`
	PauseForced bool       `json:"pause_forced,omitempty"`
	// StalledSince: set while the step is flagged stalled (limits.stall_minutes): when its
	// progress last moved. It stays after the step ends, as the record of the stall.
	StalledSince *time.Time `json:"stalled_since,omitempty"`
	// Error is the code of why the step did not run or end as asked, when it is not the
	// tool's own failure: gpu_clocks_apply or gpu_clocks_mismatch.
	Error string `json:"error,omitempty"`
	// GPU records the GPU clocks of the step: what was asked, what was written, and the
	// least, mean and greatest clock seen (see <step dir>/gpu_clocks.jsonl).
	GPU *GPURecord `json:"gpu_clocks,omitempty"`
	// SkipResult and PassResult record what the step's skip_when and pass_when gave:
	// "true", "false", or "error: " and the evaluation error.
	SkipResult string `json:"skip_result,omitempty"`
	PassResult string `json:"pass_result,omitempty"`
}

// Final reports whether the step needs no more work.
func (s StepResult) Final() bool {
	switch s.Outcome {
	case OutcomeOK, OutcomeFailed, OutcomeGuard, OutcomeGuardRead, OutcomeTimeout, OutcomeStalled, OutcomeCancelled, OutcomeSkipped, OutcomeSpawnFailed:
		return true
	}
	return false
}

// Parked reports whether the step was stopped by a pause or a yield of its job and runs
// again, with the same output directory, when the job is resumed.
func (s StepResult) Parked() bool {
	return s.Outcome == OutcomePaused || s.Outcome == OutcomeYielded
}

// Props is what the model server reports about itself.
type Props struct {
	TotalSlots int    `json:"total_slots"`
	NCtx       int    `json:"n_ctx"`
	BuildInfo  string `json:"build_info,omitempty"`
}

// ServerJournalRecord says what was saved of the model server's journal for a job. The file
// is on the test machine; the record holds numbers, ids and times only. While the window
// is open (Until and Error empty) the job's end has not come yet.
type ServerJournalRecord struct {
	Path         string `json:"path"`  // relative to the job's directory; empty when nothing was saved
	Since        string `json:"since"` // RFC 3339, the machine's clock
	Until        string `json:"until"`
	LoadInWindow bool   `json:"load_in_window"` // the window holds a start of the server (the model load)
	Bytes        int64  `json:"bytes"`          // compressed size
	Truncated    bool   `json:"truncated"`
	Error        string `json:"error,omitempty"`
}

// Closed reports whether the capture was done or has failed.
func (r *ServerJournalRecord) Closed() bool { return r.Until != "" || r.Error != "" }

// JournalCounts are the log counts collected for a job's window.
type JournalCounts struct {
	Configured   string         `json:"-"`
	Counts       map[string]int `json:"counts"` // "capture_refused:byte_capacity" -> n
	ByteCapacity int            `json:"byte_capacity"`
	Error        string         `json:"error,omitempty"`
}

// Span is one finished measurement of a step, cleaned: numbers, booleans and short ids only.
type Span struct {
	JobID string          `json:"-"`
	Step  string          `json:"step"`
	Name  string          `json:"name"`
	Data  json.RawMessage `json:"data"`
}

// Notification is one titled post. Body holds cleaned values only.
type Notification struct {
	Topic    string         `json:"topic"`
	Title    string         `json:"title"`
	Priority int            `json:"priority"`
	Body     map[string]any `json:"body"`
}

// JobFilter selects jobs for a listing.
type JobFilter struct {
	States []JobState
	Owner  string
	// ReadScope restricts the jobs to those a caller who doesn't read every job may read (set
	// by the service, so counts and pages match the jobs the caller may read).
	ReadScope *JobReadScope
	// Lane restricts the jobs to one lane ("main" or "background"); empty is every lane.
	Lane string
	// Labels: only the jobs that match every selector.
	Labels []LabelSelector
	// InstalledKey orders pending jobs as the runner will take them (see RunsBefore).
	InstalledKey string
	Limit        int
	Offset       int
}

// StaleRead says how old a reading of the machine is: Name is "unit", "engine" or "gpu".
type StaleRead struct {
	Name       string `json:"name"`
	AgeSeconds int    `json:"age_seconds"`
}

// QueueState is a snapshot of the runner for status displays.
type QueueState struct {
	Paused bool   `json:"paused"`
	Halted string `json:"halted,omitempty"`
	// HaltedDetail says what the halt's code does not (the container that could not be
	// removed). EngineSweeps: containers the queue removed lately because no job owned them.
	HaltedDetail string `json:"halted_detail,omitempty"`
	// HeldLanes names the lanes the halt holds: only "main" for a halt that concerns the
	// model server (its baseline, an engine), every lane of the machine otherwise. Empty
	// when the queue is not halted.
	HeldLanes    []string         `json:"held_lanes,omitempty"`
	EngineSweeps []ContainerSweep `json:"engine_sweeps,omitempty"`
	// Machine is machine.name: what the page and the notifications call this machine.
	Machine string `json:"machine,omitempty"`
	// Labels is machine.labels: what clients select this machine by (key=value pairs).
	Labels map[string]string `json:"labels,omitempty"`
	// HostDevices and HostCapabilities report probed host hardware inventory (gpu, npu, rdma,
	// and kernel/runtime capabilities).
	HostDevices      map[rootdomain.DeviceClass][]string `json:"host_devices,omitempty"`
	HostCapabilities []string                            `json:"host_capabilities,omitempty"`
	// StaleReads: readings of the machine that the status shows from an earlier look because
	// the machine is slow to answer (omitted while every reading is fresh). The status never
	// waits for the machine; a background refresher reads it.
	StaleReads []StaleRead `json:"stale_reads,omitempty"`
	// OutputsEnabled: the daemon serves the text of job logs and result files (outputs.serve).
	OutputsEnabled bool `json:"outputs_enabled"`
	// ArtifactsEnabled: the daemon serves build artifacts (builds.serve_artifacts).
	ArtifactsEnabled bool `json:"artifacts_enabled,omitempty"`
	// Version is the daemon's build. StepsDetached: steps run outside the daemon, so a
	// restart of the daemon does not interrupt a job.
	Version       string `json:"version,omitempty"`
	StepsDetached bool   `json:"steps_detached"`
	// UIBuild is the id of the web page's build that this daemon serves. An open page
	// compares it with its own and loads itself again when they differ.
	UIBuild        string      `json:"ui_build,omitempty"`
	Seq            int64       `json:"seq"` // the change counter (see the change endpoint)
	InstalledSpec  *ServerSpec `json:"installed_server,omitempty"`
	InstalledImage string      `json:"installed_image,omitempty"` // the image tag in use, when known
	// Installed is "baseline", "variant" (installed by this daemon) or "foreign": the unit
	// is neither, so someone else changed it. InstalledSHA and InstalledSeen describe a
	// foreign unit: the start of its sha256 and when this daemon first saw it.
	Installed     string     `json:"installed"`
	InstalledSHA  string     `json:"installed_sha,omitempty"`
	InstalledSeen *time.Time `json:"installed_seen,omitempty"`
	InstalledJob  string     `json:"installed_job,omitempty"`
	InstalledKey  string     `json:"installed_key,omitempty"`
	CurrentJob    string     `json:"current_job,omitempty"`
	// Lease: the current job is a peer's lease on this machine's main lane (a worker runs here
	// for a job of the peer's). CurrentWorker: the current job has its worker on a peer.
	Lease          *LeaseNow    `json:"lease,omitempty"`
	CurrentWorker  *WorkerBrief `json:"current_worker,omitempty"`
	CurrentState   string       `json:"current_state,omitempty"`
	CurrentStep    string       `json:"current_step,omitempty"`
	CurrentSince   *time.Time   `json:"current_since,omitempty"`
	ElapsedSeconds float64      `json:"elapsed_seconds,omitempty"`
	// Background: the background jobs working now (beside the current job). BackgroundPending
	// counts the background jobs waiting for a slot; BackgroundSlots is limits.background_slots.
	Background        []BackgroundRun `json:"background,omitempty"`
	BackgroundPending int             `json:"background_pending,omitempty"`
	BackgroundSlots   int             `json:"background_slots"`
	// BackgroundWaiting: the background jobs waiting for a slot, in run order.
	BackgroundWaiting []BackgroundWait `json:"background_waiting,omitempty"`
	// Builds: the build jobs that run now (see build.go), as Background; BuildsPending,
	// BuildSlots and BuildsWaiting as their background counterparts; BuildsHeld: why the
	// build lane holds its pending builds now ("quiet job X", "memory", ...).
	Builds        []BackgroundRun  `json:"builds,omitempty"`
	BuildsPending int              `json:"builds_pending,omitempty"`
	BuildSlots    int              `json:"build_slots,omitempty"`
	BuildsWaiting []BackgroundWait `json:"builds_waiting,omitempty"`
	BuildsHeld    string           `json:"builds_held,omitempty"`
	// Memory: what is claimed of the machine's memory (with a memory block).
	Memory *MemoryClaims `json:"memory,omitempty"`
	// Cluster: on a cluster head, its members with their room, and its jobs to place (those
	// waiting and those placed); nil elsewhere.
	Cluster *ClusterState `json:"cluster,omitempty"`
	// HeldFor: on a cluster member, the cluster hold that holds or drains this machine
	// ("held for cluster job HEAD/X"); empty when none.
	HeldFor string `json:"held_for,omitempty"`
	// NoModelServer: the machine runs no model server (baseline.manage false, no engine): it
	// takes builds, leases and tiering only.
	NoModelServer bool `json:"no_model_server,omitempty"`
	// The memory guard's latest reading while a step runs, and the job's floor.
	MemAvailableGiB    *float64       `json:"mem_available_gib,omitempty"`
	MinMemAvailableGiB float64        `json:"min_mem_available_gib,omitempty"`
	Counts             map[string]int `json:"counts"`
	// States: what the machine runs while the queue has no experiment. InstalledState is
	// the state that is installed (Installed is then "state"), since InstalledStateSince.
	// DefaultState is where the machine returns when the queue's work ends ("" for the
	// baseline unit). StateWanted was applied by hand and lasts until the next job;
	// StateWhenIdle is installed once when the queue next empties. "-" in either stands
	// for the baseline unit. StateFailed is a state that could not be installed.
	// StoppedCompanions are the companion units the queue has stopped for what is installed.
	StoppedCompanions []string `json:"stopped_companions,omitempty"`
	// ServerStopped: the model server is stopped for the running job. InstalledImageID
	// is the id of the image the server was last started from (12 characters).
	ServerStopped    bool   `json:"server_stopped,omitempty"`
	InstalledImageID string `json:"installed_image_id,omitempty"`
	// Engines: the names of the engines this daemon is configured for. Engine: the engine
	// that runs now, for the job that owns it (the baseline server is then stopped).
	Engines []string      `json:"engines,omitempty"`
	Engine  *EngineStatus `json:"engine,omitempty"`
	// UnitSHA is the sha256 (12 characters) of the unit that is installed, whatever its kind.
	UnitSHA             string     `json:"unit_sha,omitempty"`
	InstalledState      string     `json:"installed_state,omitempty"`
	InstalledStateSince *time.Time `json:"installed_state_since,omitempty"`
	DefaultState        string     `json:"default_state,omitempty"`
	StateWanted         string     `json:"state_wanted,omitempty"`
	StateWhenIdle       string     `json:"state_when_idle,omitempty"`
	StateFailed         string     `json:"state_failed,omitempty"`
	StateFailedCode     string     `json:"state_failed_code,omitempty"`
	// Pausing: a pause of the running job was asked for and waits for a safe point:
	// "unit" (the tool finishes its current unit) or "step" (the step ends). PausedJobs:
	// the paused jobs. HeldBy: the paused job that holds the server (no other job runs).
	Pausing string `json:"pausing,omitempty"`
	// PausePending: what that pause waits for (see PausePending); nil when none is pending.
	PausePending *PausePending `json:"pause_pending,omitempty"`
	// Resuming: paused jobs that yielded the server and wait in the order for their turn
	// to resume. They are not in Counts["pending"], but they will run.
	Resuming int `json:"resuming,omitempty"`
	// PausingSince: when the running tasks were asked to finish (Pausing is "tasks").
	// PausingLimitSeconds: after that long the step is stopped by signal.
	PausingSince        *time.Time  `json:"pausing_since,omitempty"`
	PausingLimitSeconds int         `json:"pausing_limit_seconds,omitempty"`
	PausedJobs          []PausedJob `json:"paused_jobs,omitempty"`
	HeldBy              string      `json:"held_by,omitempty"`
	// Progress of the running job and of the queue's current run; nil when there is none.
	Progress *JobProgress `json:"progress,omitempty"`
	// NotificationsWaiting: posts queued and not yet delivered; NotificationsCause: why the
	// last try failed (a class such as name_not_resolved or http_status_403, never a URL).
	NotificationsWaiting int          `json:"notifications_waiting"`
	NotificationsCause   string       `json:"notifications_cause,omitempty"`
	Run                  *RunProgress `json:"run,omitempty"`
	// GPUClocks: the GPU's clocks, when gpu_clocks.driver is set; nil otherwise.
	GPUClocks *GPUQueue `json:"gpu_clocks,omitempty"`
	// Reservation: the main lane is reserved for one owner (see Reservation); nil when not.
	Reservation *Reservation `json:"reservation,omitempty"`
	// Disk: the free space of each watched volume as last read; empty when none is watched.
	Disk []DiskLine `json:"disk,omitempty"`
	// Resources: the external hosts tools may require, with their state; empty when none
	// is configured.
	Resources []ResourceStatus `json:"resources,omitempty"`
}

// EngineStatus is an engine that runs for a job. Healthy: it answered its health path at the
// last look (a few seconds old at most); false while it loads.
type EngineStatus struct {
	Name     string `json:"name"`
	Job      string `json:"job"`
	ImageTag string `json:"image_tag,omitempty"`
	Healthy  bool   `json:"healthy"`
}

// Reservation keeps the main lane for one owner for a while: the main-lane jobs of other
// owners stay pending (a job already running is not touched), and the owner's own jobs start
// in their usual order. It ends at the first of its deadline (EndsAt), the grace period
// (once the owner's first main-lane job has started, when the owner has had no main-lane job
// running, pending or paused for GraceMinutes) and a cancel.
type Reservation struct {
	Owner   string    `json:"owner"`
	Created time.Time `json:"created"`
	// EndsAt is the deadline set by the minutes given when it was made.
	EndsAt time.Time `json:"ends_at"`
	// GraceMinutes: how long the owner may have no main-lane job before the reservation ends.
	GraceMinutes int `json:"grace_minutes"`
	// FirstJobStarted: a main-lane job of the owner has started (or was running) under this
	// reservation; the grace period applies from then on.
	FirstJobStarted bool `json:"first_job_started"`
	// GraceEndsAt is set while the grace period runs: the owner has no main-lane job now.
	GraceEndsAt *time.Time `json:"grace_ends_at,omitempty"`
	// HoldBackground: the background lane's pending jobs of other owners wait too.
	HoldBackground bool   `json:"hold_background"`
	Note           string `json:"note,omitempty"`
}

// Reservation limits and the default grace period.
const (
	MinReserveMinutes   = 1
	MaxReserveMinutes   = 1440
	MaxReserveGrace     = 120
	DefaultReserveGrace = 5
	MaxReserveNote      = 200
)

// MachineState is what the runner remembers about the unit on the test machine.
type MachineState struct {
	Ours         []string `json:"ours"`          // sha256 of variants this runner installed
	Dirty        bool     `json:"dirty"`         // a variant may be installed
	DirtyRestart bool     `json:"dirty_restart"` // the unit changed and the server was not yet seen healthy
	InstalledJob string   `json:"installed_job,omitempty"`
	InstalledKey string   `json:"installed_key,omitempty"`
	Configured   string   `json:"configured,omitempty"`
	Since        string   `json:"since,omitempty"`
	// State is the named state that is installed and verified; empty for the baseline
	// unit and for a job's variant. StateSHA is the unit it rendered to, StateSince when
	// it was installed.
	State    string `json:"state,omitempty"`
	StateSHA string `json:"state_sha,omitempty"`
	// StoppedCompanions are the companion units this runner stopped and has to start again.
	StoppedCompanions []string `json:"stopped_companions,omitempty"`
	// ImageID is the id the unit's image tag had in the store when the server was last
	// started by this runner ("" when not known). ServerStopped: this runner stopped the
	// model server for a job and has to start it again.
	ImageID       string `json:"image_id,omitempty"`
	ServerStopped bool   `json:"server_stopped,omitempty"`
	// EngineUnit is the engine unit this runner started and has to stop, EngineJob the
	// job that owns it ("" when no engine runs or is known to). Both are written before
	// the unit is started, so a crash right after still finds the unit.
	EngineUnit string `json:"engine_unit,omitempty"`
	EngineJob  string `json:"engine_job,omitempty"`
	// EngineLease is the id of the worker lease the engine was started with ("" for an engine
	// without a worker). An engine connects to its worker only when it starts, so it is
	// started again whenever the job's lease is another one.
	EngineLease string `json:"engine_lease,omitempty"`
	// InstalledSHA is the sha256 of the unit this runner last installed or verified.
	InstalledSHA string     `json:"installed_sha,omitempty"`
	StateSince   *time.Time `json:"state_since,omitempty"`
}

// NotifyTest is the outcome of a test notification.
type NotifyTest struct {
	Delivered bool   `json:"delivered"`
	Cause     string `json:"cause,omitempty"` // why not, as a class; never a URL
	Topic     string `json:"topic"`
	Waiting   int    `json:"waiting"` // posts queued and not yet delivered
}

// Pause modes and what happens to the server while a job is paused.
const (
	PauseGraceful = "graceful" // at the next safe point: when the tool finishes its current unit
	PauseNow      = "now"      // at once; the unit in flight is lost and redone on resume
	// PauseToolExit is the mode of a job parked by a yield: nobody asked for it, the tool's
	// exit status did (see YieldExit).
	PauseToolExit = "tool_exit"
	// PauseResourceWait is the mode of a job parked because the queue was paused while it
	// waited for a resource: it goes on by itself once the resource is ready.
	PauseResourceWait = "resource_wait"
	ServerHold        = "hold"  // the variant stays installed and no other job runs
	ServerYield       = "yield" // the baseline is restored and other jobs run
)

// PauseRequest asks the runner to pause the running job.
type PauseRequest struct {
	Mode   string    `json:"mode"`
	Server string    `json:"server"`
	At     time.Time `json:"at"`
}

// PauseMessage says in words what pausing a job does to the server and the other jobs. lane
// is the job's lane; server is hold or yield (ignored for a background job). The command
// line, the page and the MCP tool give it back as it is.
func PauseMessage(lane, server string) string {
	switch {
	case lane == LaneBackground:
		return "this job's background slot is freed while it is paused (resume-job takes a slot again when one is free); the main lane continues"
	case lane == LaneBuild:
		return "this build's slot and its claim are freed while it is paused, and its workspace may be reused by another build (resume-job starts it again when a slot and its claim are free, with a new fetch if its workspace is gone); the main lane continues"
	case server == ServerYield:
		return "the baseline is then restored and other jobs run; the variant is installed again on resume"
	}
	return "the variant stays installed and no other job runs until resume-job or cancel; the main lane is held; use --yield (pause-job --yield) to let other jobs run"
}

// PauseInfo describes a paused job.
type PauseInfo struct {
	Mode   string    `json:"mode"`
	Server string    `json:"server"`
	At     time.Time `json:"at"`   // when the job was paused
	Step   string    `json:"step"` // the step that runs again on resume; empty when the next one has not started
	// YieldReason and YieldExit: set when a tool's exit status parked the job (a yield):
	// "tool_exit" and the status. Server is then yield.
	YieldReason string `json:"yield_reason,omitempty"`
	YieldExit   int    `json:"yield_exit,omitempty"`
	// WaitingFor and WaitingSince: the job is parked until this resource is ready; the
	// queue wakes the resource and puts the job back in line by itself. WaitFailed is
	// WaitTimeout once the resource did not become ready in time (the job then waits for a
	// person), at WaitFailedAt.
	WaitingFor   string     `json:"waiting_for,omitempty"`
	WaitingSince *time.Time `json:"waiting_since,omitempty"`
	WaitFailed   string     `json:"wait_failed,omitempty"`
	WaitFailedAt *time.Time `json:"wait_failed_at,omitempty"`
}

// BackgroundRun is a background job that is working now: its state and the step it runs.
type BackgroundRun struct {
	ID    string     `json:"id"`
	Owner string     `json:"owner"`
	State string     `json:"state"`
	Step  string     `json:"step,omitempty"`
	Since *time.Time `json:"since,omitempty"` // when the job began
	// StepSince: when the current step began; absent between steps.
	StepSince *time.Time `json:"step_since,omitempty"`
	// Pausing: "tasks" while a pause waits for the running tasks to finish; empty otherwise.
	Pausing string `json:"pausing,omitempty"`
	// Progress: how far this background job is (its own progress bar), as the main job's.
	Progress *JobProgress `json:"progress,omitempty"`
}

// BackgroundWait is a background job waiting for a slot, in run order.
type BackgroundWait struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`
	Priority int    `json:"priority"`
	Index    int    `json:"index"` // 1 is next in the background lane
	Steps    int    `json:"steps"`
	// Hold: why it waits for memory or a quiet job (see claims.go).
	Hold string `json:"hold,omitempty"`
}

// PausedJob is a paused job in the queue state.
type PausedJob struct {
	ID              string    `json:"id"`
	Lane            string    `json:"lane,omitempty"`
	Server          string    `json:"server"`
	At              time.Time `json:"at"`
	Step            string    `json:"step,omitempty"`
	ResumeRequested bool      `json:"resume_requested"`
	// YieldReason and YieldExit: the job yielded because its tool exited with a status of
	// its yield_exits. Yields is the number of such yields so far.
	YieldReason string `json:"yield_reason,omitempty"`
	YieldExit   int    `json:"yield_exit,omitempty"`
	Yields      int    `json:"yields,omitempty"`
	// WaitingFor, WaitingSince and WaitFailed: see PauseInfo.
	WaitingFor   string     `json:"waiting_for,omitempty"`
	WaitingSince *time.Time `json:"waiting_since,omitempty"`
	WaitFailed   string     `json:"wait_failed,omitempty"`
}
