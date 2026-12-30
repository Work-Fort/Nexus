// SPDX-License-Identifier: Apache-2.0
package service

import (
	"encoding/json"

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
	return s.replicatedSection(domain.ConfigSectionCloudPools)
}
