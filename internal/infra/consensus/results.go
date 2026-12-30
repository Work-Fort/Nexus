// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// ErrConflict is wrapped by every ConflictError: a conditional command found the replicated state
// different from what it required and changed nothing.
var ErrConflict = errors.New("cluster state conflict")

// ConflictError reports why a conditional (compare-and-swap) command was refused. Check is a
// stable, machine-readable reason that is part of the API (for example "name_exists").
type ConflictError struct {
	Check  string `json:"check"`
	VMID   string `json:"vm_id,omitempty"`
	MoveID string `json:"move_id,omitempty"`
	Owner  string `json:"owner_node,omitempty"`
	Epoch  uint64 `json:"epoch,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (e *ConflictError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Check, e.Detail)
	}
	return e.Check
}

// Unwrap makes errors.Is(err, ErrConflict) true.
func (e *ConflictError) Unwrap() error { return ErrConflict }

// Is makes a refused policy revision match ErrPolicyRevisionConflict.
func (e *ConflictError) Is(target error) bool {
	return target == ErrPolicyRevisionConflict && e.Check == CheckPolicyRevision
}

// Conflict checks. They are part of the API.
const (
	CheckNameExists     = "name_exists"
	CheckRaftIDInUse    = "raft_id_in_use"
	CheckRaftIDMismatch = "raft_id_mismatch"
	CheckNotFound       = "not_found"
	CheckNotOwner       = "not_owner"
	CheckEpochMismatch  = "epoch_mismatch"
	CheckMoveOpen       = "move_open"
	CheckMoveDecided    = "move_decided"
	CheckInvalid        = "invalid"
	CheckPolicyRevision = "policy_revision"
)

// resultLogCap bounds how many apply results a node remembers. A proposer reads its result right
// after the entry applies, so only the most recent entries matter.
const resultLogCap = 4096

// resultLog remembers the outcome of recently applied commands that carried a request ID. It is
// local, observational data: it is never part of a snapshot and never changes the replicated state.
type resultLog struct {
	mu    sync.Mutex
	byID  map[string]error
	order []string
}

func (r *resultLog) record(id string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = make(map[string]error)
	}
	if _, seen := r.byID[id]; !seen {
		r.order = append(r.order, id)
	}
	r.byID[id] = err
	for len(r.order) > resultLogCap {
		delete(r.byID, r.order[0])
		r.order = r.order[1:]
	}
}

// take returns and forgets the result recorded for id.
func (r *resultLog) take(id string) (error, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	err, ok := r.byID[id]
	if ok {
		delete(r.byID, id)
	}
	return err, ok
}

// Result returns (and forgets) the outcome of the applied command that carried requestID. ok is
// false when no such command has applied on this node (or it was forgotten).
func (f *ClusterFSM) Result(requestID string) (err error, ok bool) {
	return f.results.take(requestID)
}

// NewRequestID returns a random request ID for CoordinationCommand.RequestID.
func NewRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ProposeChecked proposes cmd on the leader, waits for it to apply locally and returns the
// command's own outcome: nil, a *ConflictError when a condition failed, or the error that made
// the proposal fail. It needs the ClusterFSM.
func (n *RaftNode) ProposeChecked(ctx context.Context, cmd CoordinationCommand) error {
	if n.clusterFSM == nil {
		return errors.New("checked proposals need the cluster state machine")
	}
	if cmd.RequestID == "" {
		cmd.RequestID = NewRequestID()
	}
	if _, err := n.Propose(ctx, cmd); err != nil {
		return err
	}
	res, ok := n.clusterFSM.Result(cmd.RequestID)
	if !ok {
		return fmt.Errorf("proposal %s applied without a recorded result", cmd.RequestID)
	}
	return res
}

// SyncableOp reports whether followers may forward op to the leader's SyncPath.
func SyncableOp(op CoordinationOp) bool {
	switch op {
	case OpUpsertNode, OpDeleteNode, OpRegisterNode,
		OpUpsertVM, OpDeleteVM,
		OpReserveVM, OpBeginMove, OpCommitMove, OpAbortMove, OpForceOwner,
		OpUpsertDrive, OpDeleteDrive,
		OpUpsertNetwork, OpDeleteNetwork,
		OpSetConfig, OpSetKV, OpDeleteKV,
		OpRecordNodeCapability,
		OpSetCordon, OpSetTaints:
		return true
	}
	return false
}

// invalidCommand reports a command that can never apply (an unknown op or a payload that does
// not decode). Every node reaches the same verdict, so it is the entry's recorded result, like a
// refused condition, and never stops the state machine.
func invalidCommand(format string, args ...any) error {
	return &ConflictError{Check: CheckInvalid, Detail: fmt.Sprintf(format, args...)}
}

// ValidateSyncCommand checks a cluster sync command before it is proposed: the op is syncable
// and its payload decodes into the op's record. The state machine records the same failures as
// invalid results, but refusing them up front keeps them out of the log.
func ValidateSyncCommand(cmd CoordinationCommand) error {
	if !SyncableOp(cmd.Op) {
		return invalidCommand("unsupported cluster sync op %q", cmd.Op)
	}
	var target any
	optional := false
	switch cmd.Op {
	case OpUpsertNode:
		target, optional = &ClusterNodeRecord{}, true
	case OpRegisterNode:
		target = &RegisterNodePayload{}
	case OpDeleteNode:
		target, optional = &deleteNodePayload{}, true
	case OpUpsertVM:
		target = &ClusterVMRecord{}
	case OpReserveVM, OpBeginMove, OpCommitMove, OpAbortMove, OpForceOwner:
		target = &OwnershipPayload{}
	case OpUpsertDrive:
		target = &ClusterDriveRecord{}
	case OpUpsertNetwork:
		target = &ClusterNetworkRecord{}
	case OpDeleteNetwork:
		if cmd.Key == "" {
			return invalidCommand("%s needs a key", cmd.Op)
		}
		return nil
	case OpRecordNodeCapability:
		target = &NodeCapabilityPayload{}
	case OpSetCordon, OpSetTaints:
		if cmd.NodeID == "" {
			return invalidCommand("%s needs a node id", cmd.Op)
		}
		return nil
	default:
		return nil
	}
	if len(cmd.Payload) == 0 {
		if optional {
			return nil
		}
		return invalidCommand("%s needs a payload", cmd.Op)
	}
	if err := json.Unmarshal(cmd.Payload, target); err != nil {
		return invalidCommand("decode %s payload: %v", cmd.Op, err)
	}
	return nil
}
