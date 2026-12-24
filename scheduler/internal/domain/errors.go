package domain

import (
	"errors"
	"strings"
)

// Error sentinels. Infra wraps them with context; callers check with errors.Is.
var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrInvalidJob        = errors.New("invalid job")
	ErrNotPending        = errors.New("job is not pending")
	ErrAlreadyFinished   = errors.New("job is already finished")
	ErrNotRequeueable    = errors.New("only a failed or cancelled job can be requeued")
	ErrNoBaseline        = errors.New("baseline unit text is not known yet")
	ErrNotRunning        = errors.New("the job is not running a step or installing its server; only a job with a running step or an install can be paused, and a job paused with its server held can be released (pause-job --yield)")
	ErrNotPaused         = errors.New("the job is not paused")
	ErrPauseNotResumable = errors.New("the running step's tool is not marked resumable: it can only be paused at once (--now), and the step then starts from the beginning on resume")
	ErrBadPause          = errors.New("the server choice of a pause is hold or yield")
	ErrMachine           = errors.New("test machine command failed")

	// Reservations of the main lane.
	ErrReservationOwner   = errors.New("reservation: the owner is required: letters, digits, dot, underscore and dash")
	ErrReservationMinutes = errors.New("reservation: minutes must be a whole number from 1 to 1440")
	ErrReservationGrace   = errors.New("reservation: grace must be a whole number of minutes from 0 to 120")
	ErrReservationNote    = errors.New("reservation: the note is at most 200 characters, without control characters")
	ErrReservationField   = errors.New("reservation: unknown field; the fields are owner, minutes, grace_minutes, hold_background and note")
	ErrReservationActive  = errors.New("reservation: the main lane is already reserved")
	ErrNoReservation      = errors.New("no reservation is active")
)

// ValidationError lists every problem found in a job document. It is ErrInvalidJob.
type ValidationError struct {
	Problems []string
	// What was checked: "job" (when empty) or "state".
	What string
}

// Title is "invalid job" or "invalid state".
func (e *ValidationError) Title() string {
	if e.What != "" {
		return "invalid " + e.What
	}
	return "invalid job"
}

func (e *ValidationError) Error() string { return e.Title() + ": " + strings.Join(e.Problems, "; ") }
func (e *ValidationError) Unwrap() error { return ErrInvalidJob }

// FatalError stops the runner. Code is a short id (foreign_unit, backup_sha_mismatch, ...).
type FatalError struct {
	Code string
	// Detail says what the code alone does not (a container's name); it holds no host path.
	Detail string
}

func (e *FatalError) Error() string { return "fatal: " + e.Code }

// JobFailure ends one job (image_missing, health_timeout, ...); the runner carries on.
type JobFailure struct {
	Code string
}

func (e *JobFailure) Error() string { return "job failed: " + e.Code }

// Halt codes and job error codes used across the service, the API and the notifications.
const (
	CodeForeignUnit         = "foreign_unit"
	CodeBackupMismatch      = "backup_sha_mismatch"
	CodeBackupRead          = "backup_read_mismatch"
	CodeRestoreSHA          = "restore_sha_mismatch"
	CodeRestoreHealth       = "restore_health"
	CodeRestoreProps        = "restore_props_mismatch"
	CodeRemoteError         = "remote_error"
	CodeImageMissing        = "image_missing"
	CodeInstallSHA          = "install_sha_mismatch"
	CodeServiceFailed       = "service_failed"
	CodeHealthTimeout       = "health_timeout"
	CodePropsMismatch       = "props_mismatch"
	CodeStepFailed          = "step_failed"
	CodeInvalidJob          = "invalid_job"
	CodeNotResumable        = "crash_not_resumable"
	CodeTooManyResumes      = "too_many_resumes"
	CodeInterruptedByReboot = "interrupted_by_reboot"
	CodeCancelled           = "cancelled"
	// CodeDependencyFailed: a job of start_after failed or was cancelled, so the job never ran.
	CodeDependencyFailed = "dependency_failed"
	// CodeYieldLimit: a step's tool yielded more than limits.max_tool_yields times (the step fails).
	CodeYieldLimit = "yield_limit"
	// CodeCompanionStop: a companion unit could not be stopped for a job (the job fails).
	// CodeCompanionRestore: a companion unit could not be started again (the runner halts).
	CodeCompanionStop = "companion_stop"
	// CodeImageAbsent: a locally built image is not in the machine's store (it is never
	// pulled). CodeServerNotStopped: the model server did not stop for a job that runs
	// with it stopped.
	CodeImageAbsent      = "image_absent"
	CodeServerNotStopped = "server_not_stopped"
	CodeCompanionRestore = "companion_restore"
	// An engine job (see engine.go): the engine did not answer its health path in time,
	// its unit stopped before it did (or while the job needed it), the engine is no longer
	// configured, or it did not stop (the runner halts: two servers must never compete
	// for the port).
	CodeEngineHealthTimeout = "engine_health_timeout"
	CodeEngineExited        = "engine_exited"
	CodeEngineNotConfigured = "engine_not_configured"
	CodeEngineStop          = "engine_not_stopped"
	CodeEngineModelsDir     = "engine_models_dir"
	// CodeEngineStopFailed: an engine's container could not be removed (the runner halts,
	// and the baseline server is not started beside it).
	CodeEngineStopFailed = "engine_stop_failed"
	// CodeEngineCloudBroker: the job's engine needs the host network or a network a cloud
	// broker cannot isolate (EngineSettings.CloudBrokerRefusal), and this node is a cloud
	// broker. The job fails; the queue goes on.
	CodeEngineCloudBroker = "engine_cloud_broker"
	// CodeEngineNoLocalWorkloads: the job (or a lease's worker) needs an engine started on
	// this node, and this node runs no local workloads (scheduler.local_workloads: false).
	// The job fails; the queue goes on.
	CodeEngineNoLocalWorkloads = "engine_no_local_workloads"
)

// mainLaneHalts are the halt codes that concern only the main lane: the model server's
// baseline (its backup, restore and check), its install and companions, and engines that did
// not come up. The jobs beside the main lane (the background and build lanes) never touch
// these, so they keep starting while the queue is halted with one of them. Every other code
// concerns the whole machine and holds every lane: a container that cannot be removed, the
// GPU clocks, the disk, a code not listed here, and any halt that may leave a server running
// whose memory no lane counts: an engine or model server that did not stop
// (CodeEngineStop, CodeServerNotStopped) or a unit someone else installed in the server's
// place (CodeForeignUnit). On unified memory, jobs started beside such a process could
// overcommit the machine.
var mainLaneHalts = map[string]bool{
	CodeBackupMismatch:      true,
	CodeBackupRead:          true,
	CodeRestoreSHA:          true,
	CodeRestoreHealth:       true,
	CodeRestoreProps:        true,
	CodeRemoteError:         true,
	CodeImageMissing:        true,
	CodeImageAbsent:         true,
	CodeInstallSHA:          true,
	CodeServiceFailed:       true,
	CodeHealthTimeout:       true,
	CodePropsMismatch:       true,
	CodeCompanionRestore:    true,
	CodeEngineHealthTimeout: true,
	CodeEngineExited:        true,
	CodeEngineNotConfigured: true,
	CodeEngineModelsDir:     true,
}

// HaltHoldsAllLanes reports whether a halt with code holds every lane of the machine, not
// only the main one. An empty code holds nothing.
func HaltHoldsAllLanes(code string) bool {
	return code != "" && !mainLaneHalts[code]
}

// HeldLanes names the lanes a halt with code holds, in order (nil when code is empty).
// lanes are the lanes beside the main one that this machine runs.
func HeldLanes(code string, lanes ...string) []string {
	if code == "" {
		return nil
	}
	out := []string{LaneMain}
	if HaltHoldsAllLanes(code) {
		out = append(out, lanes...)
	}
	return out
}
