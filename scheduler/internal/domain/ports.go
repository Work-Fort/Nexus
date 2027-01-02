package domain

import (
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// JobStore keeps jobs. NextPending is the queue: one ordered query.
type JobStore interface {
	// CreateJob stores a new pending job. An empty ID is filled in by the store.
	CreateJob(ctx context.Context, j *Job) error
	GetJob(ctx context.Context, id string) (*Job, error)
	// ListJobs returns one page and the total number of matches.
	ListJobs(ctx context.Context, f JobFilter) ([]*Job, int, error)
	// UpdateJob saves the run record, times and error. It does not change state or priority.
	UpdateJob(ctx context.Context, j *Job) error
	// SetPriority changes a pending job's priority and clears its position; ErrNotPending
	// otherwise.
	SetPriority(ctx context.Context, id string, priority int) error
	// NextPending returns the pending job of a lane to run next, in the order RunsBefore
	// defines. ErrNotFound when none.
	NextPending(ctx context.Context, lane, installedKey string) (*Job, error)
	CountJobs(ctx context.Context) (map[JobState]int, error)
	// CountJobsIn counts the jobs of one lane by state.
	CountJobsIn(ctx context.Context, lane string) (map[JobState]int, error)
	// ListPlacedBy returns the jobs a cluster head of that name placed here (spec.placed_by),
	// oldest first.
	ListPlacedBy(ctx context.Context, head string) ([]*Job, error)
}

// QueueOrderStore serves the queue's order and the moves within it.
type QueueOrderStore interface {
	// PendingInOrder returns every pending job of a lane in the order the runner will take them.
	PendingInOrder(ctx context.Context, lane, installedKey string) ([]*Job, error)
	// SetPositions sets the positions of pending jobs in one step; ErrNotPending if one of
	// them is no longer pending (nothing is changed then).
	SetPositions(ctx context.Context, positions map[string]int) error
	// CountAttempts counts the job rootID and the jobs requeued from it.
	CountAttempts(ctx context.Context, rootID string) (int, error)
	// LatestAttempt returns the newest job of a retry chain (rootID, or the job requeued from
	// it with the highest attempt); ErrNotFound when the chain has none.
	LatestAttempt(ctx context.Context, rootID string) (*Job, error)
}

// JobStateStore persists the state machine's state and the cancel request.
type JobStateStore interface {
	JobState(ctx context.Context, id string) (JobState, error)
	SetJobState(ctx context.Context, id string, s JobState) error
	RequestCancel(ctx context.Context, id string) error
}

// SpanStore keeps the cleaned spans of a job.
type SpanStore interface {
	// SaveSpan stores a span once; it reports false when the span was already stored.
	SaveSpan(ctx context.Context, s Span) (bool, error)
	ListSpans(ctx context.Context, jobID string) ([]Span, error)
}

// SettingStore keeps small named values: the pause and halt flags, the machine state, the
// cached baseline unit.
type SettingStore interface {
	GetSetting(ctx context.Context, key string) (string, bool, error)
	SetSetting(ctx context.Context, key, value string) error
	DeleteSetting(ctx context.Context, key string) error
}

// HealthChecker answers whether the store works.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// Store combines the storage ports for the composition root.
type Store interface {
	JobStore
	QueueOrderStore
	JobStateStore
	SpanStore
	SettingStore
	StateStore
	EngineStateStore
	UsageStore
	ExecutionStore
	ConfigStore
	HealthChecker
	io.Closer
}

// UnitControl reads and replaces the model server's unit file on the test machine.
type UnitControl interface {
	UnitSHA(ctx context.Context) (string, error)
	// BackupSHA returns "" when there is no backup.
	BackupSHA(ctx context.Context) (string, error)
	ReadUnit(ctx context.Context) (string, error)
	ReadBackup(ctx context.Context) (string, error)
	// BackupUnit copies the installed unit over the backup.
	BackupUnit(ctx context.Context) error
	RestoreBackup(ctx context.Context) error
	// WriteUnit installs unit text; mkdirs are directories under the home directory to create.
	WriteUnit(ctx context.Context, text string, mkdirs []string) error
}

// ServiceControl restarts the model server's service.
type ServiceControl interface {
	// RestartService reloads units, stops the service and starts it without waiting.
	RestartService(ctx context.Context) error
	// StopService stops the model server's service and waits for it.
	StopService(ctx context.Context) error
	ServiceState(ctx context.Context) (string, error)
	// StopCompanion and StartCompanion stop and start another user unit that belongs to
	// the model server (and wait for it); CompanionActive reports whether it is active.
	StopCompanion(ctx context.Context, unit string) error
	StartCompanion(ctx context.Context, unit string) error
	CompanionActive(ctx context.Context, unit string) (bool, error)
}

// MachineProbe reads facts from the test machine.
type MachineProbe interface {
	ImageExists(ctx context.Context, ref string) (bool, error)
	// ImageID returns the id (64 hexadecimal digits) the machine's image store has for
	// ref, or "" when the image is not there. It never pulls.
	ImageID(ctx context.Context, ref string) (string, error)
	MemAvailableGiB(ctx context.Context) (float64, error)
	// Now returns the machine's time as "YYYY-MM-DD HH:MM:SS".
	Now(ctx context.Context) (string, error)
	Journal(ctx context.Context, since string) (JournalCounts, error)
}

// ServerJournalFile is the name of the saved server journal in a job's directory.
const ServerJournalFile = "server-journal.log.zst"

// ServerJournalResult is what a capture tells the daemon: a size and a flag, never text.
type ServerJournalResult struct {
	Bytes     int64 // the size of the file written (after the cap)
	Truncated bool  // the output reached the cap and was cut
}

// CaptureError is a capture that failed, with a short code (journal_failed, zstd_missing,
// zstd_failed, write_failed, bad_request).
type CaptureError struct{ Code string }

func (e *CaptureError) Error() string { return "server journal capture failed: " + e.Code }

// ServerJournaler saves a unit's journal on the test machine. The journal never passes
// through the daemon: the machine writes it, compressed, to dest and reports only a size.
type ServerJournaler interface {
	// ServerJournal writes the journal of the user unit for since (inclusive) to until
	// (exclusive), both machine times as "YYYY-MM-DD HH:MM:SS", zstd compressed, to dest
	// on the machine (a temporary name first, then a rename). The output is cut at
	// maxBytes; Truncated says so. A failure is a *CaptureError.
	ServerJournal(ctx context.Context, unit, since, until, dest string, maxBytes int64) (ServerJournalResult, error)
	// Zone returns the machine's UTC offset as "+HH:MM", to give its times a zone.
	Zone(ctx context.Context) (string, error)
}

// ResourceCommands runs the commands of a resource (wake, ready, keepalive) on the queue's
// machine, as the daemon's user.
type ResourceCommands interface {
	// Run runs argv (a program and its arguments, never through a shell on this side) and
	// returns its exit status. Its output is dropped. The command is killed after timeout;
	// err is then non-nil, as it is when the command could not be run at all, and the exit
	// status is -1.
	Run(ctx context.Context, argv []string, timeout time.Duration) (exit int, err error)
}

// Machine is everything done on the test machine.
type Machine interface {
	UnitControl
	ServiceControl
	MachineProbe
	ServerJournaler
	EngineControl
	DiskReader
	ModelMover
	ResourceCommands
	io.Closer
}

// ModelServer is the model server's HTTP side.
type ModelServer interface {
	Healthy(ctx context.Context) bool
	// HealthyAt asks another health path of the same server address (an engine's) and
	// reports whether it answered 200.
	HealthyAt(ctx context.Context, path string) bool
	// Models returns the ids of the models the server says it serves (GET /v1/models), at
	// most 16, in the order given. An error is a server that does not answer it.
	Models(ctx context.Context) ([]string, error)
	Props(ctx context.Context) (Props, error)
}

// Notifier posts one notification.
type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

// StepCommand is a fully built step invocation.
type StepCommand struct {
	Argv    []string
	Dir     string
	Env     map[string]string // added to the daemon's own environment
	LogPath string
	// Name names the step for a launcher that runs it outside the daemon (a unit name).
	// StatusPath is where such a launcher leaves the step's exit code. MaxSeconds is a
	// ceiling the launcher enforces by itself, also while no daemon watches.
	Name       string
	StatusPath string
	MaxSeconds int
	// JobID names the step's job. A launcher that labels what it starts puts it in LabelJob
	// (with Step in LabelStep; empty: not labelled), and the cloud runner derives the job's
	// cloud task name from it (see RemotePlan). Step is the step's record name.
	JobID string
	Step  string
	// Properties are systemd unit properties (NAME=VALUE) for a launcher that runs the step
	// as a unit: a build's memory limit and scheduling weights. Another launcher ignores
	// them. With MemoryMax among them the launcher also records whether the step was killed
	// for memory (see OOMReporter).
	Properties []string
	// Container runtime hints used by container-backed StepRunner adapters.
	Image               string
	Runtime             string
	Volumes             []string
	RequireDigest       bool
	MemoryBytes         int64
	WorkspaceTmpfsBytes int64
	DeviceClasses       []rootdomain.DeviceClass
	Capabilities        []string
	// Network is the container's network mode (rootdomain.NetworkNone: loopback only;
	// rootdomain.NetworkNetNS: join NetNSPath, the job attempt's own namespace).
	Network   rootdomain.NetworkMode
	NetNSPath string
	// ContainerName names the Podman container a synthesized "podman run" starts. A launcher
	// removes it (podman rm -f) when the step is stopped, and a systemd launcher also after
	// its unit ends, so no container outlives its step.
	ContainerName string
	// StepIndex identifies the step within its job (JobID). Remote, set only for a
	// cloud runtime ("cloud:<pool>"), carries the whole job's plan: one cloud task
	// runs every step of a job (see RemotePlan).
	StepIndex int
	Remote    *RemotePlan
}

// RemotePlan is what a remote runner needs to stage and submit the one task that
// runs every step of a job in a cloud pool.
type RemotePlan struct {
	TaskName string // deterministic; the idempotency key (CloudTaskName)
	// Resubmit: this step resumes an interrupted one under a new TaskName, so it
	// submits the task whatever its StepIndex.
	Resubmit bool
	Steps    []RemoteStep
	Env      map[string]string
	// Artifact globs and limits, applied by the task and again by the node.
	ArtifactGlobs []string
	MaxFileBytes  int64
	MaxTotalBytes int64
	CPUMilli      int64
	MemoryBytes   int64
	GPUs          int
	DiskBytes     int64
	Architecture  string
	SecretRefs    map[string]string
	Timeout       time.Duration
	SourceDir     string // the node-side checkout uploaded as the task's source
	// Source: the source is in object storage already (a broker without a disk).
	Source    *CloudSource
	StageDir  string // node-side directory (on disk) the source archive is spooled in and outputs are unpacked into
	StartedAt time.Time
}

// RemoteStep is one step of a RemotePlan.
type RemoteStep struct {
	Name    string
	Argv    []string
	Timeout time.Duration
}

// CloudStepUnit names a cloud step before it starts: cloud:<pool>/<task>#<step>.
func CloudStepUnit(pool, task string, step int) string {
	return rootdomain.CloudRuntimePrefix + pool + "/" + task + "#" + strconv.Itoa(step)
}

// IsCloudStepUnit reports whether a stored unit name is a cloud step's.
func IsCloudStepUnit(unit string) bool {
	return strings.HasPrefix(unit, rootdomain.CloudRuntimePrefix)
}

// StepDetacher is implemented by runners whose detachment depends on the step.
type StepDetacher interface {
	DetachedFor(c StepCommand) bool
}

// DetachedFor asks r whether the step c outlives the daemon: through
// StepDetacher when r implements it, else through Detached.
func DetachedFor(r StepRunner, c StepCommand) bool {
	if d, ok := r.(StepDetacher); ok {
		return d.DetachedFor(c)
	}
	return r.Detached()
}

// Labels a container-backed StepRunner puts on each step's workload.
const (
	// LabelStep names the step (its record name) beside LabelJob.
	LabelStep = "nexus.step"
	// LabelStepDeadline is when the step's own ceiling (StepCommand.MaxSeconds) ends it,
	// in RFC 3339, so a launcher that attaches to the step again keeps enforcing it.
	LabelStepDeadline = "nexus.step.deadline"
)

// ContainerRemover is a StepRunner that can remove a step's named Podman container left by an
// earlier runner (best effort; a container that is not there is no error).
type ContainerRemover interface {
	RemoveContainer(ctx context.Context, name string)
}

// OOMReporter is a StepProcess that can say, once it is done, whether the kernel killed the
// step for using more memory than its limit.
type OOMReporter interface {
	OOMKilled() bool
}

// StepHandle is what is needed to find a step again after the daemon restarted.
type StepHandle struct {
	Unit   string // the launcher's own name for it; empty for a plain child process
	PID    int
	Status string // the file the step's exit code is left in; empty for a plain child process
}

// AttachState says what became of a step an earlier daemon started.
type AttachState int

// The states of a step found again.
const (
	StepGone     AttachState = iota // not running and no result: it has to be run again
	StepRunning                     // still running: carry on watching it
	StepFinished                    // it ended while nobody watched: its exit code is known
	// StepUnconfirmed: it was about to be started, and whether it was is not known. Starting
	// it again under the same unit finds it if it was.
	StepUnconfirmed
)

// StepRunner starts experiment tools as subprocesses, never through a shell.
type StepRunner interface {
	Start(ctx context.Context, c StepCommand) (StepProcess, error)
	// Attach finds a step an earlier daemon started. For StepRunning and StepFinished the
	// returned process is watched like a started one.
	Attach(ctx context.Context, h StepHandle) (StepProcess, AttachState)
	// Detached reports whether steps outlive the daemon that started them.
	Detached() bool
	// KillOrphan kills a step process group left by an earlier runner, if its command
	// line still holds marker.
	KillOrphan(ctx context.Context, pid int, marker string) bool
}

// StepProcess is a running step.
type StepProcess interface {
	PID() int
	Handle() StepHandle
	Done() <-chan struct{}
	// ExitCode is valid after Done is closed.
	ExitCode() int
	// Stop ends the whole process group and waits for it.
	Stop(ctx context.Context)
}

// SpanSource reads the raw spans a step has written to its result directory.
type SpanSource interface {
	// ReadSpans calls fn for each span file under dir whose name skip does not report.
	ReadSpans(ctx context.Context, dir string, skip func(name string) bool, fn func(name string, raw map[string]any)) error
	// ReadProgress returns the content of the step's progress file in dir and the file's
	// modification time, or false when there is none or it is larger than MaxProgressBytes.
	ReadProgress(ctx context.Context, dir string) ([]byte, time.Time, bool)
	// RequestPause puts the pause request file into the step's result directory, in
	// one move, for a tool that pauses by file; ClearPause removes it (a missing file is
	// not an error).
	RequestPause(ctx context.Context, dir string, at time.Time, reason string) error
	ClearPause(ctx context.Context, dir string) error
}

// PauseRequestFile is the file a tool that pauses by file looks for in its result
// directory. PausedExit is the exit status with which such a tool says "paused cleanly".
const (
	PauseRequestFile = "pause.request"
	PausedExit       = 75
)

// How a tool is paused gracefully.
const (
	PauseByProgress = "progress" // stopped when "done" rises in its progress file
	PauseByFile     = "file"     // asked by a request file; it exits by itself
)

// Recorder counts what the runner does, for metrics. Every argument is a short id written
// by this program (an outcome, a tool's name, an error code), never text from a job.
type Recorder interface {
	JobFinished(outcome string)
	StepFinished(tool, outcome string)
	SpanFinished(tool string)
	// ServerRestart counts a restart of the model server: "ok", or the code of why it did
	// not come up as expected. seconds is the time until it answered (0 when it did not).
	ServerRestart(outcome string, seconds float64)
	GuardTrip(reason string)
	// LogEvents adds the model server's log counts of one job, by event and reason.
	LogEvents(counts map[string]int)
	// ServerJournal counts one capture of the server's journal: "ok", "truncated" or "error".
	ServerJournal(outcome string)
	// Reservation counts the end of a main-lane reservation: "time", "grace", "cancelled"
	// or "unused" (the time ran out and no job of the owner had started).
	Reservation(end string)
	// DiskLowRefusal counts a step that was not started because its volume would be left
	// below its minimum free space.
	DiskLowRefusal()
	// ResourceWake counts a wake command run for a resource: "ok", or "failed" (a non-zero
	// exit, or it could not be run). ResourceKeepalive counts a keepalive run the same
	// way. ResourceReadyTimeout counts a wait that ended because the resource was not
	// ready in time.
	ResourceWake(resource, outcome string)
	ResourceKeepalive(resource, outcome string)
	ResourceReadyTimeout(resource string)
	// LaneTime adds the length of an interval of the usage ledger that has just ended:
	// class is busy, idle or down; kind is the interval's kind (the reason, for idle).
	LaneTime(machine, lane, class, kind string, seconds float64)
	// EnergyCounted adds the change of the machine's energy counter between two readings,
	// in microjoules (a wrap of the counter counted from its range).
	EnergyCounted(machine string, microjoules uint64)
}

// NoRecorder records nothing.
type NoRecorder struct{}

func (NoRecorder) JobFinished(string)                               {}
func (NoRecorder) StepFinished(string, string)                      {}
func (NoRecorder) SpanFinished(string)                              {}
func (NoRecorder) ServerRestart(string, float64)                    {}
func (NoRecorder) GuardTrip(string)                                 {}
func (NoRecorder) LogEvents(map[string]int)                         {}
func (NoRecorder) ServerJournal(string)                             {}
func (NoRecorder) Reservation(string)                               {}
func (NoRecorder) DiskLowRefusal()                                  {}
func (NoRecorder) ResourceWake(string, string)                      {}
func (NoRecorder) ResourceKeepalive(string, string)                 {}
func (NoRecorder) ResourceReadyTimeout(string)                      {}
func (NoRecorder) LaneTime(string, string, string, string, float64) {}
func (NoRecorder) EnergyCounted(string, uint64)                     {}
