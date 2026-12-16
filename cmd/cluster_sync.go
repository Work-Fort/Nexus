// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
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
		client: &http.Client{Timeout: 3 * time.Second, Transport: rt},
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
	return s.proposeOrForward(ctx, consensus.CoordinationCommand{
		Op:  consensus.OpDeleteVM,
		Key: id,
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

func (s *raftClusterSyncer) proposeOrForward(ctx context.Context, cmd consensus.CoordinationCommand) error {
	syncCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	_, leaderAddr, isLeader := s.rn.LeaderAddr()
	if isLeader {
		_, err := s.rn.Propose(syncCtx, cmd)
		return err
	}
	if strings.TrimSpace(leaderAddr) == "" {
		return fmt.Errorf("no elected raft leader for cluster sync")
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(syncCtx, http.MethodPost, strings.TrimRight(leaderAddr, "/")+"/v1/cluster/sync", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("leader sync %s returned HTTP %d", leaderAddr, resp.StatusCode)
	}
	return nil
}
