// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

type raftClusterSyncer struct {
	rn     *consensus.RaftNode
	client *http.Client
}

func newRaftClusterSyncer(rn *consensus.RaftNode, rt http.RoundTripper) *raftClusterSyncer {
	return &raftClusterSyncer{
		rn:     rn,
		client: &http.Client{Timeout: 5 * time.Second, Transport: rt},
	}
}

func (s *raftClusterSyncer) SyncVM(ctx context.Context, vm *domain.VM) error {
	if s.rn == nil || vm == nil {
		return nil
	}
	payload, err := json.Marshal(consensus.ClusterVMRecord{
		ID:        vm.ID,
		NodeID:    vm.NodeID,
		Name:      vm.Name,
		State:     string(vm.State),
		Image:     vm.Image,
		Runtime:   vm.Runtime,
		IP:        vm.IP,
		NetworkID: vm.NetworkID,
	})
	if err != nil {
		return err
	}
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:      consensus.OpUpsertVM,
		Key:     vm.ID,
		NodeID:  vm.NodeID,
		Payload: payload,
	})
}

func (s *raftClusterSyncer) DeleteVM(ctx context.Context, id string) error {
	if s.rn == nil {
		return nil
	}
	// Only the owner may delete the record; a copy left behind by a move can't.
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:     consensus.OpDeleteVM,
		Key:    id,
		NodeID: s.rn.ID(),
	})
}

func (s *raftClusterSyncer) SyncDrive(ctx context.Context, d *domain.Drive) error {
	if s.rn == nil || d == nil {
		return nil
	}
	payload, err := json.Marshal(consensus.ClusterDriveRecord{
		ID:        d.ID,
		NodeID:    d.NodeID,
		Name:      d.Name,
		SizeBytes: d.SizeBytes,
		MountPath: d.MountPath,
		VMID:      d.PrimaryVMID(),
	})
	if err != nil {
		return err
	}
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:      consensus.OpUpsertDrive,
		Key:     d.ID,
		NodeID:  d.NodeID,
		Payload: payload,
	})
}

func (s *raftClusterSyncer) DeleteDrive(ctx context.Context, id string) error {
	if s.rn == nil {
		return nil
	}
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:  consensus.OpDeleteDrive,
		Key: id,
	})
}

func (s *raftClusterSyncer) SyncNetwork(ctx context.Context, n *domain.VirtualNetwork) error {
	if s.rn == nil || n == nil {
		return nil
	}
	rulesRaw, err := json.Marshal(n.FirewallRules)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(consensus.ClusterNetworkRecord{
		ID:            n.ID,
		NodeID:        n.NodeID,
		Name:          n.Name,
		CIDR:          n.CIDR,
		Gateway:       n.Gateway,
		BridgeName:    n.BridgeName,
		Isolation:     string(n.Isolation),
		VPNExpose:     n.VPNExpose,
		FirewallRules: rulesRaw,
	})
	if err != nil {
		return err
	}
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:      consensus.OpUpsertNetwork,
		Key:     n.ID,
		NodeID:  n.NodeID,
		Payload: payload,
	})
}

func (s *raftClusterSyncer) DeleteNetwork(ctx context.Context, id string) error {
	if s.rn == nil {
		return nil
	}
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:  consensus.OpDeleteNetwork,
		Key: id,
	})
}

// proposeOrForward applies cmd on the leader and returns its own outcome. A refused condition
// comes back as a *domain.ConflictError; no known leader as domain.ErrUnavailable.
func (s *raftClusterSyncer) proposeOrForward(ctx context.Context, cmd consensus.CoordinationCommand) error {
	syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if cmd.RequestID == "" {
		cmd.RequestID = consensus.NewRequestID()
	}
	err := s.rn.ProposeOrForward(syncCtx, s.client, cmd)
	var ce *consensus.ConflictError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ce):
		return &domain.ConflictError{Check: ce.Check, VMID: ce.VMID, Detail: ce.Error()}
	case errors.Is(err, consensus.ErrNoLeader):
		return fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	return err
}

// ReserveVMName reserves name for vmID, owned by node (reserve_vm).
func (s *raftClusterSyncer) ReserveVMName(ctx context.Context, vmID, name, node string) error {
	payload, err := json.Marshal(consensus.OwnershipPayload{VMID: vmID, Name: name, Node: node})
	if err != nil {
		return err
	}
	err = s.proposeOrForward(ctx, consensus.CoordinationCommand{Op: consensus.OpReserveVM, Key: vmID, NodeID: node, Payload: payload})
	var ce *domain.ConflictError
	if errors.As(err, &ce) && ce.Check == consensus.CheckNameExists {
		ce.Detail = fmt.Sprintf("a vm named %q already exists in the cluster", name)
		return ce
	}
	if err != nil && !errors.Is(err, domain.ErrConflict) && !errors.Is(err, domain.ErrUnavailable) {
		return fmt.Errorf("%w: reserve vm name in the cluster: %w", domain.ErrUnavailable, err)
	}
	return err
}

func toOwnership(r consensus.ClusterVMRecord) domain.VMOwnership {
	return domain.VMOwnership{VMID: r.ID, Name: r.Name, OwnerNode: r.Owner(), Epoch: r.Epoch, MoveID: r.MoveID,
		State: r.State, UpdatedAt: time.UnixMilli(r.UpdatedAt).UTC()}
}

func toMove(m consensus.ClusterMoveRecord) domain.VMMove {
	return domain.VMMove{ID: m.ID, VMID: m.VMID, From: m.From, To: m.To, Epoch: m.Epoch, Decided: m.Decided}
}

// VMOwnership reads the VM's ownership record from this node's replica.
func (s *raftClusterSyncer) VMOwnership(vmID string) (domain.VMOwnership, bool, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil {
		return domain.VMOwnership{}, false, nil
	}
	rec, ok, err := fsm.VM(vmID)
	if err != nil || !ok {
		return domain.VMOwnership{}, ok, err
	}
	return toOwnership(rec), true, nil
}

// VMMove reads a move record from this node's replica.
func (s *raftClusterSyncer) VMMove(moveID string) (domain.VMMove, bool, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil || moveID == "" {
		return domain.VMMove{}, false, nil
	}
	m, ok, err := fsm.Move(moveID)
	if err != nil || !ok {
		return domain.VMMove{}, ok, err
	}
	return toMove(m), true, nil
}

// VMMoves reads the moves of a VM from this node's replica, oldest first.
func (s *raftClusterSyncer) VMMoves(vmID string) ([]domain.VMMove, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil {
		return nil, nil
	}
	moves, err := fsm.Moves(vmID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.VMMove, 0, len(moves))
	for _, m := range moves {
		out = append(out, toMove(m))
	}
	return out, nil
}

// OwnedVMs returns the VM records owned by node.
func (s *raftClusterSyncer) OwnedVMs(node string) ([]domain.VMOwnership, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil {
		return nil, nil
	}
	recs, err := fsm.VMs("")
	if err != nil {
		return nil, err
	}
	var out []domain.VMOwnership
	for _, r := range recs {
		if r.Owner() == node {
			out = append(out, toOwnership(r))
		}
	}
	return out, nil
}

// DriveIDs returns the IDs of the drive records the cluster has for node.
func (s *raftClusterSyncer) DriveIDs(node string) ([]string, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil {
		return nil, nil
	}
	drives, err := fsm.Drives(node)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(drives))
	for _, d := range drives {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

// NetworkIDs returns the IDs of the network records the cluster has for node.
func (s *raftClusterSyncer) NetworkIDs(node string) ([]string, error) {
	fsm := s.rn.ClusterFSM()
	if fsm == nil {
		return nil, nil
	}
	return fsm.NetworkIDs(node)
}

// Connected reports whether a Raft leader is known.
func (s *raftClusterSyncer) Connected() bool {
	leaderID, _, isLeader := s.rn.LeaderAddr()
	return isLeader || leaderID != ""
}
