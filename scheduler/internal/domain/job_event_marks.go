// SPDX-License-Identifier: Apache-2.0
package domain

import "context"

// The lifecycle events of a job that must reach the webhook subscribers even when the daemon
// stops between the state change and the queueing of its event. The store records, per job,
// which of them are due (set with the state change itself) and which were queued.
const (
	JobEventBitStarted   = 1 << iota // job.started: the job entered running
	JobEventBitArtifacts             // job.artifacts_ready: the build's artifacts were collected
	JobEventBitFinished              // job.finished: the job ended
)

// JobEventBitsFor is the lifecycle event that a move to state makes due (0: none).
func JobEventBitsFor(state JobState) int {
	switch {
	case state == JobRunning:
		return JobEventBitStarted
	case state.Terminal():
		return JobEventBitFinished
	}
	return 0
}

// JobEventsOwed is a job with lifecycle events due that were not queued.
type JobEventsOwed struct {
	Job    *Job
	Due    int
	Queued int
}

// Missing returns the bits due and not queued.
func (o JobEventsOwed) Missing() int { return o.Due &^ o.Queued }

// JobEventLedger records which lifecycle events of a job were queued for the webhook
// subscribers. The store sets the due bits itself: SetJobState the started and finished
// ones, UpdateJob the artifacts one (once BuildRun.Collected is set).
type JobEventLedger interface {
	// MarkJobEventsQueued records that the events of bits were queued for job id.
	MarkJobEventsQueued(ctx context.Context, id string, bits int) error
	// JobsOwingEvents returns up to limit jobs with due events not yet queued, oldest first.
	JobsOwingEvents(ctx context.Context, limit int) ([]JobEventsOwed, error)
}
