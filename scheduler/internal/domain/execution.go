// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"time"
)

// What Nexus records about each execution of a job (GET /v1/jobs/{id}/execution-attempts).
// The rules are those of Proto's nexus/v1/job_execution_attempts.proto.

// ExecutionRole says whether a record is of something that ran.
type ExecutionRole string

// The roles: a worker ran the job, a head only placed it on a member.
const (
	ExecutionWorker ExecutionRole = "worker"
	ExecutionHead   ExecutionRole = "head"
)

// ExecutionState is how an execution ended, or that it has not.
type ExecutionState string

// The execution states; only running is not terminal.
const (
	ExecutionRunning     ExecutionState = "running"
	ExecutionDone        ExecutionState = "done"
	ExecutionFailed      ExecutionState = "failed"
	ExecutionCancelled   ExecutionState = "cancelled"
	ExecutionInterrupted ExecutionState = "interrupted"
	ExecutionLost        ExecutionState = "lost"
)

// ExecutionStateOf is the end of an execution whose job ended in s.
func ExecutionStateOf(s JobState) ExecutionState {
	switch s {
	case JobDone:
		return ExecutionDone
	case JobCancelled:
		return ExecutionCancelled
	}
	return ExecutionFailed
}

// ExecutionPhaseKind is what was going on during a phase.
type ExecutionPhaseKind string

// The phase kinds. Mixed: several that cannot be told apart, never counted as command time.
const (
	PhaseMixed   ExecutionPhaseKind = "mixed"
	PhaseFetch   ExecutionPhaseKind = "fetch"
	PhaseInstall ExecutionPhaseKind = "install"
	PhaseSetup   ExecutionPhaseKind = "setup"
	PhaseCommand ExecutionPhaseKind = "command"
	PhaseCollect ExecutionPhaseKind = "collect"
	PhaseRestore ExecutionPhaseKind = "restore"
)

// ExecutionEvidence is how good recorded times are.
type ExecutionEvidence string

// The evidence levels: an unknown duration is absent, never 0.
const (
	EvidenceMeasured    ExecutionEvidence = "measured"
	EvidenceApproximate ExecutionEvidence = "approximate"
	EvidenceUnknown     ExecutionEvidence = "unknown"
)

// Reasons given with evidence.
const (
	ReasonStillRunning      = "still_running"
	ReasonNotLaunched       = "not_launched"
	ReasonDaemonRestart     = "daemon_restart"
	ReasonLastHeartbeat     = "last_heartbeat"
	ReasonExitRecord        = "exit_record"
	ReasonEndedUnwatched    = "ended_while_daemon_down"
	ReasonStartNotRecorded  = "start_not_recorded"
	ReasonLaunchUncertain   = "launch_uncertain"
	ReasonNotSeparated      = "phases_not_separated"
	ReasonClockSet          = "clock_set"
	ReasonMemberLost        = "member_lost"
	ReasonMemberUnreachable = "member_unreachable"
)

// ExecutionPhase is one phase of an execution, of a step or (StepID "") of the whole job.
type ExecutionPhase struct {
	ID         string             `json:"id"`
	Kind       ExecutionPhaseKind `json:"kind"`
	StepID     string             `json:"step_id,omitempty"`
	StepName   string             `json:"step_name,omitempty"`
	StartedAt  *time.Time         `json:"started_at,omitempty"`
	FinishedAt *time.Time         `json:"finished_at,omitempty"`
	// DurationMS: nil is unknown, 0 a known zero.
	DurationMS *int64            `json:"duration_ms,omitempty"`
	Evidence   ExecutionEvidence `json:"evidence"`
	Reason     string            `json:"reason,omitempty"`
	// Open: the phase has not ended.
	Open bool `json:"open,omitempty"`
}

// ExecutionAttempt is one execution of a job. Its ID never changes and is never reused.
type ExecutionAttempt struct {
	ID        string
	JobID     string
	Attempt   int
	RetryOf   string
	Role      ExecutionRole
	HeadJobID string // a worker's: the head's job, when a head placed this one
	// Member and MemberJobID: a head's: where the job was placed, and the job there.
	Member      string
	MemberJobID string
	NodeID      string
	State       ExecutionState
	StartedAt   *time.Time
	FinishedAt  *time.Time
	Evidence    ExecutionEvidence
	Reason      string
	// The admitted allocation; nil: not known. An empty DeviceClasses: none was allocated.
	MemoryMiB     *int32
	VCPUs         *float64
	DeviceClasses *[]string
	Phases        []ExecutionPhase
}

// OpenPhase is the phase that has not ended, or nil.
func (a *ExecutionAttempt) OpenPhase() *ExecutionPhase {
	if n := len(a.Phases); n > 0 && a.Phases[n-1].Open {
		return &a.Phases[n-1]
	}
	return nil
}

// AddPhase appends p under a phase ID of its own.
func (a *ExecutionAttempt) AddPhase(p ExecutionPhase) {
	p.ID = fmt.Sprintf("p%d", len(a.Phases)+1)
	a.Phases = append(a.Phases, p)
}

// EnterPhase ends the open phase at at and starts one of kind; nothing changes when that
// phase is the open one already.
func (a *ExecutionAttempt) EnterPhase(kind ExecutionPhaseKind, stepID, stepName string, at time.Time) {
	if p := a.OpenPhase(); p != nil && p.Kind == kind && p.StepID == stepID {
		return
	}
	a.EndPhase(at)
	a.AddPhase(ExecutionPhase{Kind: kind, StepID: stepID, StepName: stepName, StartedAt: &at,
		Evidence: EvidenceUnknown, Reason: ReasonStillRunning, Open: true})
}

// EndPhase ends the open phase at an instant that was observed.
func (a *ExecutionAttempt) EndPhase(at time.Time) { a.endPhase(&at, EvidenceMeasured, "") }

// EndPhaseApprox ends the open phase at a derived instant; EndPhaseUnknown at one nobody knows.
func (a *ExecutionAttempt) EndPhaseApprox(at time.Time, reason string) {
	a.endPhase(&at, EvidenceApproximate, reason)
}

// EndPhaseUnknown ends the open phase without an end: its duration stays unknown.
func (a *ExecutionAttempt) EndPhaseUnknown(reason string) { a.endPhase(nil, EvidenceUnknown, reason) }

func (a *ExecutionAttempt) endPhase(at *time.Time, ev ExecutionEvidence, reason string) {
	p := a.OpenPhase()
	if p == nil {
		return
	}
	p.Open, p.FinishedAt, p.Evidence, p.Reason = false, at, ev, reason
	switch {
	case at == nil:
		return
	case p.StartedAt == nil:
		p.Evidence, p.Reason = EvidenceUnknown, ReasonStartNotRecorded
		return
	case at.Before(*p.StartedAt):
		p.FinishedAt, p.Evidence, p.Reason = nil, EvidenceUnknown, ReasonClockSet
		return
	}
	ms := at.Sub(*p.StartedAt).Milliseconds()
	p.DurationMS = &ms
	if p.Kind == PhaseMixed && ev == EvidenceMeasured {
		p.Evidence, p.Reason = EvidenceApproximate, ReasonNotSeparated
	}
}

// NoCommand records the known zero of a command that was never launched.
func (a *ExecutionAttempt) NoCommand(stepID, stepName string) {
	var zero int64
	a.AddPhase(ExecutionPhase{Kind: PhaseCommand, StepID: stepID, StepName: stepName, DurationMS: &zero,
		Evidence: EvidenceMeasured, Reason: ReasonNotLaunched})
}

// End ends the attempt; at nil: the end is not known.
func (a *ExecutionAttempt) End(state ExecutionState, at *time.Time, ev ExecutionEvidence, reason string) {
	a.State, a.FinishedAt, a.Evidence, a.Reason = state, at, ev, reason
	if ev != EvidenceUnknown && a.StartedAt == nil {
		a.Evidence, a.Reason = EvidenceUnknown, ReasonStartNotRecorded
	}
}

// ExecutionStore keeps the execution attempts of jobs.
type ExecutionStore interface {
	// SaveExecution stores a new attempt or, by its ID, how a stored one went on. What
	// identifies a stored attempt (job, attempt, role, node, start) is never changed.
	SaveExecution(ctx context.Context, a *ExecutionAttempt) error
	// ListExecutions lists a job's attempts, oldest first.
	ListExecutions(ctx context.Context, jobID string) ([]*ExecutionAttempt, error)
}
