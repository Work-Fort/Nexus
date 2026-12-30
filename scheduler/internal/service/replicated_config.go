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

// isReplicatedSection reports whether section is cluster-wide: with consensus it lives in
// the ClusterFSM and is written through Raft, without it in this node's store.
func isReplicatedSection(section string) bool {
	return section == domain.ConfigSectionCloudPools || section == domain.ConfigSectionExec
}

// replicatedSection reads a cluster-wide section from ClusterFSM. ok is false without
// consensus.
func (s *Service) replicatedSection(section string) (raw json.RawMessage, found, ok bool, err error) {
	_, fsm := s.clusterFSM()
	if fsm == nil {
		return nil, false, false, nil
	}
	rec, found, err := fsm.ConfigSection(section)
	if err != nil {
		return nil, false, true, err
	}
	return rec.Body, found, true, nil
}

// proposeSection writes a cluster-wide section through Raft with the body this node read as
// the precondition, then reads it back so a lost race is reported rather than hidden.
func (s *Service) proposeSection(ctx context.Context, section string, prev json.RawMessage, prevFound bool, clean json.RawMessage) error {
	pre := rootdomain.ConfigAbsent
	if prevFound {
		pre = rootdomain.ConfigBodyHash(prev)
	}
	_, err := s.ProposeClusterSync(ctx, rootdomain.CoordinationCommand{
		Op: rootdomain.OpSetConfig, Key: section, Payload: clean, Precondition: pre,
	})
	if err != nil {
		return err
	}
	for i := 0; i < 40; i++ {
		raw, found, _, err := s.replicatedSection(section)
		if err != nil {
			return err
		}
		if found && bytes.Equal(raw, clean) {
			return nil
		}
		if found != prevFound || (found && !bytes.Equal(raw, prev)) {
			return fmt.Errorf("%s: %w (read it again and retry)", section, rootdomain.ErrConfigConflict)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s: proposed but not yet applied on this node; read it again to confirm", section)
}
