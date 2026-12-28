package domain

import (
	"context"
	"errors"
	"fmt"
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

// jobTransitions is the job state machine's transition table: for each state, the
// triggers it permits and the state each one leads to.
//
//	pending -> installing -> running -> collecting -> [restoring ->] done | failed | cancelled
//	running -> paused -> installing (pause and resume of a job, on request)
//
// Every active state can end the job: a crash recovery may have to finish it from
// wherever the last runner left it. TriggerResume in installing re-enters installing.
var jobTransitions = func() map[JobState]map[JobTrigger]JobState {
	end := func(extra map[JobTrigger]JobState) map[JobTrigger]JobState {
		m := map[JobTrigger]JobState{TriggerFinish: JobDone, TriggerFail: JobFailed, TriggerCancel: JobCancelled}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	return map[JobState]map[JobTrigger]JobState{
		JobPending: {TriggerStart: JobInstalling, TriggerCancel: JobCancelled, TriggerFail: JobFailed},
		JobInstalling: end(map[JobTrigger]JobState{
			TriggerInstalled: JobRunning, TriggerRestore: JobRestoring, TriggerRequeue: JobPending, TriggerResume: JobInstalling,
		}),
		JobPaused: end(map[JobTrigger]JobState{TriggerUnpause: JobInstalling}),
		JobRunning: end(map[JobTrigger]JobState{
			TriggerPause: JobPaused, TriggerCollect: JobCollecting, TriggerRestore: JobRestoring, TriggerResume: JobInstalling,
		}),
		JobCollecting: end(map[JobTrigger]JobState{TriggerRestore: JobRestoring, TriggerResume: JobInstalling}),
		JobRestoring:  end(nil),
	}
}()

// ErrTransitionNotPermitted is returned when a trigger is not permitted in the job's
// current state.
var ErrTransitionNotPermitted = errors.New("job state transition not permitted")

// NextJobState returns the state the trigger leads to from the given state, or
// ErrTransitionNotPermitted.
func NextJobState(from JobState, trigger JobTrigger) (JobState, error) {
	to, ok := jobTransitions[from][trigger]
	if !ok {
		return from, fmt.Errorf("%w: no transition from state %s for trigger %d", ErrTransitionNotPermitted, from, int(trigger))
	}
	return to, nil
}

// JobMachine is the job state machine over externally stored state.
type JobMachine struct {
	accessor func(ctx context.Context) (JobState, error)
	mutator  func(ctx context.Context, state JobState) error
}

// ConfigureJobMachine builds the job state machine over externally stored state: the
// accessor reads the current state and the mutator stores the new one.
func ConfigureJobMachine(
	accessor func(ctx context.Context) (JobState, error),
	mutator func(ctx context.Context, state JobState) error,
) *JobMachine {
	return &JobMachine{accessor: accessor, mutator: mutator}
}

// FireCtx reads the current state, checks the trigger is permitted and stores the
// destination state (also for a re-entry into the same state). A refused trigger
// leaves the state untouched.
func (m *JobMachine) FireCtx(ctx context.Context, trigger JobTrigger) error {
	from, err := m.accessor(ctx)
	if err != nil {
		return err
	}
	to, err := NextJobState(from, trigger)
	if err != nil {
		return err
	}
	return m.mutator(ctx, to)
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
