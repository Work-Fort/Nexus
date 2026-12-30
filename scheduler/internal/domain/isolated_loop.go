// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"time"
)

// IsolatedPendingJob is an admitted isolated job this member has not claimed yet.
type IsolatedPendingJob struct {
	ID      string // the member job id
	Attempt uint32
}

// IsolatedOpenHeadJob is a head's isolated job that has not ended.
type IsolatedOpenHeadJob struct {
	ID        string
	ChangedAt time.Time // the last change of its intent (its submission when never dispatched)
}

// IsolatedFinishedHeadJob is an ended head job whose job.finished is still owed. Generation is the
// head generation that ended.
type IsolatedFinishedHeadJob struct {
	ID         string
	Generation uint64
	State      string
	Raw        []byte
	FinishedAt time.Time
}

// IsolatedLoopStore is what the member executor loop and the static head's dispatch loop read and
// write besides the ledger and the head intent. Head rows and member rows share one table; each
// method touches only its own kind.
type IsolatedLoopStore interface {
	// IsolatedPendingMemberJobs lists the admitted, unclaimed member jobs, oldest first.
	IsolatedPendingMemberJobs(ctx context.Context) ([]IsolatedPendingJob, error)
	// IsolatedOpenHeadJobs lists the head jobs that have not ended, oldest first.
	IsolatedOpenHeadJobs(ctx context.Context) ([]IsolatedOpenHeadJob, error)
	// FinishIsolatedHeadJob ends a head job (done, failed or cancelled) and makes its
	// job.finished due in one statement, only while its intent still is basedOn
	// (ErrIsolatedCASConflict) and it has not ended (ErrAlreadyFinished).
	FinishIsolatedHeadJob(ctx context.Context, id string, basedOn IsolatedHeadIntent, state, code string) error
	// IsolatedHeadJobsOwingFinished lists the ended head jobs whose job.finished was not queued.
	IsolatedHeadJobsOwingFinished(ctx context.Context) ([]IsolatedFinishedHeadJob, error)
	// MarkIsolatedFinishedQueued records that the job.finished of that generation was queued.
	MarkIsolatedFinishedQueued(ctx context.Context, id string, generation uint64) error
}
