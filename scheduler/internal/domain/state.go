package domain

import (
	"context"
	"fmt"

	"github.com/qmuntal/stateless"
)

// JobState is a job's place in its life cycle.
type JobState int

const (
	JobPending JobState = iota
	JobInstalling
	JobRunning
	JobCollecting
	JobRestoring
	JobDone
	JobFailed
	JobCancelled
	// JobPaused: a running job that was paused on request. It keeps its results and the
	// runner picks it up again on resume. (Added last: states are stored as numbers.)
	JobPaused
)

var jobStateNames = [...]string{"pending", "installing", "running", "collecting", "restoring", "done", "failed", "cancelled", "paused"}

// AllJobStates lists every state in life-cycle order.
func AllJobStates() []JobState {
	return []JobState{JobPending, JobInstalling, JobRunning, JobPaused, JobCollecting, JobRestoring, JobDone, JobFailed, JobCancelled}
}

func (s JobState) String() string {
	if int(s) < 0 || int(s) >= len(jobStateNames) {
		return fmt.Sprintf("state(%d)", int(s))
	}
	return jobStateNames[s]
}

func (s JobState) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *JobState) UnmarshalText(b []byte) error {
	v, err := ParseJobState(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseJobState turns a state name into a JobState.
func ParseJobState(name string) (JobState, error) {
	for i, n := range jobStateNames {
		if n == name {
			return JobState(i), nil
		}
	}
	return 0, fmt.Errorf("unknown job state %q", name)
}

// Terminal reports whether the job is finished.
func (s JobState) Terminal() bool { return s == JobDone || s == JobFailed || s == JobCancelled }

// Active reports whether the runner is working on the job.
func (s JobState) Active() bool { return s != JobPending && !s.Terminal() }

// JobTrigger moves a job from one state to another.
type JobTrigger int

const (
	TriggerStart     JobTrigger = iota // pending -> installing
	TriggerInstalled                   // installing -> running
	TriggerCollect                     // running -> collecting
	TriggerRestore                     // installing, running or collecting -> restoring
	TriggerFinish                      // -> done
	TriggerFail                        // -> failed
	TriggerCancel                      // -> cancelled
	TriggerRequeue                     // installing -> pending (the machine could not be used; not the job's fault)
	TriggerResume                      // an active state -> installing (after a runner restart)
	TriggerPause                       // running -> paused (on request)
	TriggerUnpause                     // paused -> installing (on request)
)

// ConfigureJobMachine builds the job state machine over externally stored state.
//
//	pending -> installing -> running -> collecting -> [restoring ->] done | failed | cancelled
//	running -> paused -> installing (pause and resume of a job, on request)
func ConfigureJobMachine(
	accessor func(ctx context.Context) (stateless.State, error),
	mutator func(ctx context.Context, state stateless.State) error,
) *stateless.StateMachine {
	sm := stateless.NewStateMachineWithExternalStorage(accessor, mutator, stateless.FiringQueued)

	sm.Configure(JobPending).
		Permit(TriggerStart, JobInstalling).
		Permit(TriggerCancel, JobCancelled).
		Permit(TriggerFail, JobFailed)

	// Every active state can end the job: a crash recovery may have to finish it from
	// wherever the last runner left it.
	end := func(s JobState) *stateless.StateConfiguration {
		return sm.Configure(s).
			Permit(TriggerFinish, JobDone).
			Permit(TriggerFail, JobFailed).
			Permit(TriggerCancel, JobCancelled)
	}
	end(JobInstalling).
		Permit(TriggerInstalled, JobRunning).
		Permit(TriggerRestore, JobRestoring).
		Permit(TriggerRequeue, JobPending).
		PermitReentry(TriggerResume)
	end(JobPaused).
		Permit(TriggerUnpause, JobInstalling)
	end(JobRunning).
		Permit(TriggerPause, JobPaused).
		Permit(TriggerCollect, JobCollecting).
		Permit(TriggerRestore, JobRestoring).
		Permit(TriggerResume, JobInstalling)
	end(JobCollecting).
		Permit(TriggerRestore, JobRestoring).
		Permit(TriggerResume, JobInstalling)
	end(JobRestoring)

	return sm
}

// TriggerFor returns the trigger that ends a job in the given terminal state.
func TriggerFor(final JobState) JobTrigger {
	switch final {
	case JobDone:
		return TriggerFinish
	case JobCancelled:
		return TriggerCancel
	}
	return TriggerFail
}
