// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Leadership is a daemon's hold on a database that several daemons can reach: one of them is
// the leader, and only its writes commit.
type Leadership interface {
	// Epoch is the number of this leadership; each new leader of the database has a higher one.
	Epoch() int64
	// Lost is closed as soon as the leadership is known to be lost. It never comes back: the
	// daemon has to stop, and start again as a new candidate.
	Lost() <-chan struct{}
	// Err says why the leadership was lost; nil while it is held.
	Err() error
}

var (
	// ErrLeadershipLost: another daemon leads the database, or the lock on it is gone.
	// Nothing of the refused write was committed.
	ErrLeadershipLost = errors.New("this daemon no longer leads the scheduler database")
	// ErrNotLeader: the store was opened without taking the leadership; it only reads.
	ErrNotLeader = errors.New("the scheduler database is open for reading only")
	// ErrDispatchConflict: the attempt is already recorded with another spec, provider or task.
	ErrDispatchConflict = errors.New("the dispatch is recorded differently")
	// ErrStepLogConflict: the write does not continue the stored log. Read it again with
	// StepLog and go on from there.
	ErrStepLogConflict = errors.New("the write does not continue the stored step log")
	// ErrStepObjectConflict: the name is already recorded for another object.
	ErrStepObjectConflict = errors.New("the step object is recorded differently")
)

// CloudTaskKey is the provider-side name of one attempt of a job's step: always the same for
// the same attempt, at most 64 letters, digits and dashes (what providers take as a client
// token).
func CloudTaskKey(jobID, step string, attempt int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s%d:%s%d", len(jobID), jobID, len(step), step, attempt))
	return "nexus-" + hex.EncodeToString(sum[:20])
}

// DispatchState is how far a cloud dispatch got.
type DispatchState string

// An intended dispatch may or may not have reached the provider; a submitted one did; an
// ended one needs nothing more.
const (
	DispatchIntended  DispatchState = "intended"
	DispatchSubmitted DispatchState = "submitted"
	DispatchEnded     DispatchState = "ended"
)

// CloudDispatch is the record of one provider task, written before it is asked for.
type CloudDispatch struct {
	TaskKey    string // CloudTaskKey of the next three
	JobID      string
	Step       string // for a task that runs a whole job: the task's name
	Attempt    int
	Provider   string
	SpecDigest string // what was asked for: the same key never stands for two specs
	State      DispatchState
	TaskRef    string // the provider's id of the task, once it is known
	Outcome    string // how it ended
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// StepLogState is where the reading of a provider's log stands: the provider's cursor and the
// state of the filter that cuts the step's part out of it.
type StepLogState struct {
	Cursor    string
	ReadBytes int64 // bytes read from the provider, markers included
	InStep    bool
	Ended     bool
	Trailing  bool
	SawMarker bool
	Partial   []byte // the start of a line whose end was not read yet
}

// StepLog is a step's stored log.
type StepLog struct {
	State StepLogState
	// NextSeq is the seq of the next chunk.
	NextSeq int64
	// Bytes is the length of the step's log, JobBytes that of all logs of the job.
	Bytes, JobBytes int64
	// SegmentEnd is the offset up to which the log is in segments; the rest is in chunks.
	SegmentEnd int64
}

// StepLogInfo is a log in the list of a job's logs.
type StepLogInfo struct {
	Step      string
	Bytes     int64
	UpdatedAt time.Time
}

// StepLogChunk is a piece of a step's log in the database.
type StepLogChunk struct {
	Seq   int64
	Start int64 // the offset of Data in the step's log
	Data  []byte
}

// StepLogSegment is an immutable piece [Start, End) of a step's log in object storage.
type StepLogSegment struct {
	Start, End int64
	ObjectKey  string
	SHA256     string // of the log bytes, in lowercase hexadecimal
}

// StepLogRead is a consistent view of a step's log from an offset on: first the segments that
// hold it, then the chunks after the last segment.
type StepLogRead struct {
	Log      StepLog
	Segments []StepLogSegment
	Chunks   []StepLogChunk
}

// StepLogRef names a step's log and says how much of it is not in object storage.
type StepLogRef struct {
	JobID, Step string
	Backlog     int64
}

// CloudStepRun is how a started cloud step stands.
type CloudStepRun struct {
	Unit      string // the unit it was started as (CloudStepUnit)
	StartedAt time.Time
	Status    []byte // its result; empty while it runs
}

// Kinds of step objects.
const (
	StepObjectOutput = "output"
	StepObjectSpan   = "span"
)

// StepObject says where an output or a span file of a step is in object storage.
type StepObject struct {
	Step      string
	Kind      string // StepObjectOutput or StepObjectSpan
	Name      string
	ObjectKey string
	Offset    int64 // where it starts in the object
	Size      int64
	SHA256    string
	CreatedAt time.Time // set by StepObjects
}

// CloudDispatchStore keeps the dispatches of cloud steps. A leader records the intent, asks
// the provider for a task named TaskKey, and confirms it. After an uncertain answer or a
// restart it finds the dispatch among OpenDispatches, looks the key up at the provider, and
// adopts the task or asks for it again.
type CloudDispatchStore interface {
	// RecordDispatch stores d as intended. When the attempt is already recorded it changes
	// nothing and returns what is stored with created false; ErrDispatchConflict when that
	// has another spec or provider.
	RecordDispatch(ctx context.Context, d CloudDispatch) (stored CloudDispatch, created bool, err error)
	// ConfirmDispatch records the provider's task for the key. Confirming the same task again
	// is no error; another one is ErrDispatchConflict, an ended dispatch ErrAlreadyFinished.
	ConfirmDispatch(ctx context.Context, taskKey, taskRef string) error
	// EndDispatch records that nothing is left to do for the task. The first outcome stays.
	EndDispatch(ctx context.Context, taskKey, outcome string) error
	// OpenDispatches lists the dispatches that have not ended, oldest first.
	OpenDispatches(ctx context.Context) ([]CloudDispatch, error)
}

// StepLogStore keeps the logs of cloud steps.
type StepLogStore interface {
	// AppendStepLog adds data to the step's log as chunk seq and stores st, both or neither.
	// seq is the log's NextSeq (0 for a new log), else ErrStepLogConflict. Empty data only
	// stores st and uses no seq.
	AppendStepLog(ctx context.Context, jobID, step string, seq int64, data []byte, st StepLogState) (StepLog, error)
	// StepLog returns how the log stands; ErrNotFound when nothing was stored yet.
	StepLog(ctx context.Context, jobID, step string) (StepLog, error)
	// ReadStepLog returns the log from offset on. The chunks stop after maxBytes, but there
	// is at least one when there are any.
	ReadStepLog(ctx context.Context, jobID, step string, offset, maxBytes int64) (StepLogRead, error)
	// CommitStepLogSegment makes an uploaded and verified segment the place of its part of
	// the log and deletes the chunks it covers, both or neither. The segment has to start
	// where the last one ended and to end where a chunk ends, and its digest has to be that
	// of the chunks; else ErrStepLogConflict, and nothing is deleted. Committing the same
	// segment again is no error.
	CommitStepLogSegment(ctx context.Context, jobID, step string, seg StepLogSegment) error
	// StepLogs lists a job's logs by step.
	StepLogs(ctx context.Context, jobID string) ([]StepLogInfo, error)
	// StepLogBacklog is how many bytes of all logs are in chunks, not in segments.
	StepLogBacklog(ctx context.Context) (int64, error)
	// PendingStepLogs lists at most limit logs with bytes in chunks that were not written to
	// for idle, the one written longest ago first.
	PendingStepLogs(ctx context.Context, idle time.Duration, limit int) ([]StepLogRef, error)
}

// CloudStepRunStore keeps the started cloud steps and their results.
type CloudStepRunStore interface {
	// StartStepRun records that the step runs as unit and forgets its result. For another
	// unit than the recorded one the reading of its log starts over (what is stored of the
	// log stays); the same unit goes on where it was.
	StartStepRun(ctx context.Context, jobID, step, unit string) error
	// EndStepRun records the result of the step that runs as unit. The first one stays;
	// ErrNotFound when the step does not run as unit.
	EndStepRun(ctx context.Context, jobID, step, unit string, status []byte) error
	// StepRun returns how the step stands; ErrNotFound when it was never started.
	StepRun(ctx context.Context, jobID, step string) (CloudStepRun, error)
}

// StepObjectStore is the index of the outputs and span files of cloud steps.
type StepObjectStore interface {
	// AddStepObjects records objects, all or none. Recording the same one again is no error;
	// another one under the same name is ErrStepObjectConflict.
	AddStepObjects(ctx context.Context, jobID string, objects []StepObject) error
	// StepObjects lists a job's objects by step, kind and name.
	StepObjects(ctx context.Context, jobID string) ([]StepObject, error)
	// RemoveStepObjects forgets a job's objects of one kind (the objects themselves stay).
	RemoveStepObjects(ctx context.Context, jobID, kind string) error
}

// CloudStepStore is what a broker keeps about the steps it runs at a cloud provider.
type CloudStepStore interface {
	CloudDispatchStore
	StepLogStore
	CloudStepRunStore
	StepObjectStore
	// CheckLeader fails with ErrLeadershipLost when another daemon leads now. It is asked
	// before the provider is told to start, stop or delete something, which no transaction
	// can fence.
	CheckLeader(ctx context.Context) error
}
