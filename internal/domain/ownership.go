// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// OwnershipState is a node's durable, local claim on a VM. The cluster (Raft) decides which node
// owns a VM; each node writes down what it may do with its copy, and writes it to disk before
// the action it guards, so it can act on it without the cluster.
type OwnershipState string

const (
	// OwnershipHeld: this node owns the VM and may start it.
	OwnershipHeld OwnershipState = "held"
	// OwnershipReleasing: fenced for a move. Stopped, and may not start until Raft decides
	// the move.
	OwnershipReleasing OwnershipState = "releasing"
	// OwnershipIncoming: being received for a move. May not start until the move commits.
	OwnershipIncoming OwnershipState = "incoming"
	// OwnershipFenced: another node owns the VM in the cluster with no move from here to
	// explain it. The copy is kept, never claimed again, and may not start.
	OwnershipFenced OwnershipState = "fenced"
)

// OwnershipHold is the local hold record of one VM. A VM without one is not held here.
type OwnershipHold struct {
	VMID      string
	State     OwnershipState
	MoveID    string // the move a releasing or incoming hold is for
	Epoch     uint64 // the owner epoch the hold was taken at
	UpdatedAt time.Time
}

// OwnershipStore keeps the local hold records. PutHold returns only once the record is synced to
// disk, so a hold written before an action survives a crash right after it.
type OwnershipStore interface {
	GetHold(ctx context.Context, vmID string) (OwnershipHold, bool, error)
	PutHold(ctx context.Context, h OwnershipHold) error
	DeleteHold(ctx context.Context, vmID string) error
	ListHolds(ctx context.Context) ([]OwnershipHold, error)
}

// OutboxEntry is a pending report of a local record to the cluster. Entries are keyed by what
// they report (for example "vm:<id>"), so a newer change replaces an older one.
type OutboxEntry struct {
	Key      string
	Seq      int64 // changes every time the entry is replaced
	Attempts int
	NextAt   time.Time
}

// OutboxStore is the durable per-node proposal outbox.
type OutboxStore interface {
	// PutOutbox adds key, or replaces it (resetting its attempts) when present. It is for
	// local changes, which are due at once.
	PutOutbox(ctx context.Context, key string, now time.Time) error
	// EnsureOutbox adds key, and leaves an entry that is already pending as it is, so a
	// periodic resync doesn't cut its backoff short.
	EnsureOutbox(ctx context.Context, key string, now time.Time) error
	ListOutbox(ctx context.Context) ([]OutboxEntry, error)
	// DeleteOutbox removes key when its Seq is still seq (not replaced meanwhile).
	DeleteOutbox(ctx context.Context, key string, seq int64) error
	// DeferOutbox records a failed attempt, when key's Seq is still seq.
	DeferOutbox(ctx context.Context, key string, seq int64, attempts int, next time.Time) error
}

// VMOwnership is the cluster's ownership record of a VM.
type VMOwnership struct {
	VMID      string
	Name      string
	OwnerNode string
	Epoch     uint64
	MoveID    string
	State     string    // the VM's state as last reported, or VMRecordCreating
	UpdatedAt time.Time // when the record last changed
}

// VMRecordCreating is the state of a VM record that only reserves a name: the owning node has
// not reported the VM yet.
const VMRecordCreating = "creating"

// VMMove is the cluster's record of one VM move.
type VMMove struct {
	ID      string
	VMID    string
	From    string
	To      string
	Epoch   uint64
	Decided string // none, committed or aborted
}

// Move decisions in VMMove.Decided.
const (
	MoveUndecided = "none"
	MoveCommitted = "committed"
	MoveAborted   = "aborted"
)

// ErrConflict is wrapped by ConflictError.
var ErrConflict = errors.New("conflict")

// ConflictError is a refusal with a machine-readable check (part of the API), for example
// "name_exists" (with the existing VM's ID) or "fenced".
type ConflictError struct {
	Check  string
	VMID   string
	Detail string
}

func (e *ConflictError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Check, e.Detail)
	}
	return e.Check
}

// Unwrap makes errors.Is(err, ErrConflict) true.
func (e *ConflictError) Unwrap() error { return ErrConflict }

// Conflict checks.
const (
	CheckNameExists = "name_exists"
	CheckFenced     = "fenced"
	CheckMoveOpen   = "move_open"
)

// ReconcileItem is one finding of an ownership reconcile.
type ReconcileItem struct {
	VMID   string `json:"vm_id"`
	Name   string `json:"name,omitempty"`
	Action string `json:"action"` // what was done (or would be, in a dry run)
	Reason string `json:"reason"`
}

// ReconcileReport is the outcome of comparing a node's VMs and holds with the cluster.
type ReconcileReport struct {
	DryRun bool `json:"dry_run"`
	// Done lists what reconcile changed (or, in a dry run, would change).
	Done []ReconcileItem `json:"done"`
	// Unexplained lists what it cannot explain and leaves for the operator. Never deleted.
	Unexplained []ReconcileItem `json:"unexplained"`
}
