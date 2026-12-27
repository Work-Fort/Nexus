// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// RecordCapability records capability for this node in the replicated state, on the leader
// directly or through the leader's sync route. It is a no-op once recorded.
func (n *RaftNode) RecordCapability(ctx context.Context, client *http.Client, capability string) error {
	fsm := n.ClusterFSM()
	if fsm == nil {
		return errors.New("record capability: cluster state machine is not enabled")
	}
	if ok, err := fsm.NodeHasCapability(n.id, capability); err == nil && ok {
		return nil
	}
	raw, err := json.Marshal(NodeCapabilityPayload{NodeID: n.id, Capability: capability})
	if err != nil {
		return err
	}
	return n.ProposeOrForward(ctx, client, CoordinationCommand{Op: OpRecordNodeCapability, Key: n.id, NodeID: n.id, Payload: raw})
}

// RunCapabilityRecorder records capability for this node, retrying every interval until it is
// committed or ctx ends. Every node (witnesses included) records RemoteDeviceOwnershipCapability
// on start, so the remote-device cutover can see that every replica understands the ops.
func (n *RaftNode) RunCapabilityRecorder(ctx context.Context, client *http.Client, capability string, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, interval)
		err := n.RecordCapability(attempt, client, capability)
		cancel()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// PrepareRemoteDeviceCutover commits the preparing barrier for cutoverID on the leader and
// returns the prepare index recorded by the state machine.
func (n *RaftNode) PrepareRemoteDeviceCutover(ctx context.Context, cutoverID string) (RemoteDeviceCutover, error) {
	return n.proposeCutover(ctx, OpPrepareRemoteDeviceCutover, cutoverID)
}

// ActivateRemoteDeviceCutover commits the irreversible activation for cutoverID on the leader.
// The state machine refuses it until every barrier holds.
func (n *RaftNode) ActivateRemoteDeviceCutover(ctx context.Context, cutoverID string) (RemoteDeviceCutover, error) {
	return n.proposeCutover(ctx, OpActivateRemoteDeviceCutover, cutoverID)
}

func (n *RaftNode) proposeCutover(ctx context.Context, op CoordinationOp, cutoverID string) (RemoteDeviceCutover, error) {
	fsm := n.ClusterFSM()
	if fsm == nil {
		return RemoteDeviceCutover{}, errors.New("remote device cutover: cluster state machine is not enabled")
	}
	if _, _, leader := n.LeaderAddr(); !leader {
		return RemoteDeviceCutover{}, ErrNoLeader
	}
	raw, err := json.Marshal(RemoteDeviceCutoverPayload{CutoverID: cutoverID})
	if err != nil {
		return RemoteDeviceCutover{}, err
	}
	if err := n.ProposeChecked(ctx, CoordinationCommand{Op: op, Key: cutoverID, NodeID: n.id, Payload: raw, RequestID: NewRequestID()}); err != nil {
		return RemoteDeviceCutover{}, err
	}
	return fsm.RemoteDeviceCutoverState()
}
