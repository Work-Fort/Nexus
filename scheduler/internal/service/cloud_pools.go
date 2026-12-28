// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// OnCloudPoolsChange registers fn to be told the new cloud_pools section after every
// change: a local PUT or import, or, with consensus, a replicated OpSetConfig applied on
// this node. The pool registry uses it so new settings apply at the next admission.
func (s *Service) OnCloudPoolsChange(fn func(domain.CloudPools)) {
	s.cloudPoolsMu.Lock()
	s.cloudPoolsObs = append(s.cloudPoolsObs, fn)
	s.cloudPoolsMu.Unlock()
}

// NotifyCloudPools tells every observer about a cloud_pools body. A body that does not
// parse is ignored (it was validated before it was stored).
func (s *Service) NotifyCloudPools(raw json.RawMessage) {
	pools, err := domain.ParseCloudPools(raw)
	if err != nil {
		return
	}
	s.cloudPoolsMu.Lock()
	obs := append([]func(domain.CloudPools){}, s.cloudPoolsObs...)
	s.cloudPoolsMu.Unlock()
	for _, fn := range obs {
		fn(pools)
	}
}

// clusterFSM returns the replicated cluster state when consensus is enabled.
func (s *Service) clusterFSM() (domain.ClusterCoordinator, rootdomain.ClusterStateReader) {
	if s.nodeCtrl == nil {
		return nil, nil
	}
	s.nodeCtrl.mu.RLock()
	rn := s.nodeCtrl.raft
	s.nodeCtrl.mu.RUnlock()
	if rn == nil || rn.StateReader() == nil {
		return nil, nil
	}
	return rn, rn.StateReader()
}

// replicatedCloudPools reads cloud_pools from ClusterFSM. ok is false without consensus.
func (s *Service) replicatedCloudPools() (raw json.RawMessage, found, ok bool, err error) {
	_, fsm := s.clusterFSM()
	if fsm == nil {
		return nil, false, false, nil
	}
	rec, found, err := fsm.ConfigSection(domain.ConfigSectionCloudPools)
	if err != nil {
		return nil, false, true, err
	}
	return rec.Body, found, true, nil
}

// proposeCloudPools writes cloud_pools through Raft with the body this node read as the
// precondition, then reads it back so a lost race is reported rather than hidden.
func (s *Service) proposeCloudPools(ctx context.Context, prev json.RawMessage, prevFound bool, clean json.RawMessage) error {
	pre := rootdomain.ConfigAbsent
	if prevFound {
		pre = rootdomain.ConfigBodyHash(prev)
	}
	_, err := s.ProposeClusterSync(ctx, rootdomain.CoordinationCommand{
		Op: rootdomain.OpSetConfig, Key: domain.ConfigSectionCloudPools, Payload: clean, Precondition: pre,
	})
	if err != nil {
		return err
	}
	for i := 0; i < 40; i++ {
		raw, found, _, err := s.replicatedCloudPools()
		if err != nil {
			return err
		}
		if found && bytes.Equal(raw, clean) {
			return nil
		}
		if found != prevFound || (found && !bytes.Equal(raw, prev)) {
			return fmt.Errorf("cloud_pools: %w (read it again and retry)", rootdomain.ErrConfigConflict)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return fmt.Errorf("cloud_pools: proposed but not yet applied on this node; read it again to confirm")
}
