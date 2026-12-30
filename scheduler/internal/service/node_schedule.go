// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// localNodeScheduleSection is the internal config_sections key a standalone node (consensus
// off) keeps its cordon flag and explicitly set taints under. It is not an API config section.
const localNodeScheduleSection = "_node_schedule_state"

// localNodeSchedule is the standalone node's persisted schedule state.
type localNodeSchedule struct {
	Cordoned bool     `json:"cordoned"`
	Taints   []string `json:"taints,omitempty"`
	// TaintsSet: Taints were set explicitly and replace the configured initial taints.
	TaintsSet bool `json:"taints_set,omitempty"`
}

func (s *Service) saveLocalNodeSchedule(ctx context.Context, st localNodeSchedule) error {
	if s.store == nil {
		return nil
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.store.PutConfigSection(ctx, localNodeScheduleSection, raw); err != nil {
		return fmt.Errorf("save node schedule state: %w", err)
	}
	if st.TaintsSet {
		s.nodeCtrl.mu.Lock()
		s.nodeCtrl.taintsSet = true
		s.nodeCtrl.mu.Unlock()
	}
	return nil
}

// parseTaintStrings parses the "key[=value]:Effect" form formatTaints writes; malformed
// entries are skipped.
func parseTaintStrings(raw []string) []domain.Taint {
	out := make([]domain.Taint, 0, len(raw))
	for _, r := range raw {
		i := strings.LastIndex(r, ":")
		if i <= 0 {
			continue
		}
		kv, effect := r[:i], domain.TaintEffect(r[i+1:])
		t := domain.Taint{Key: kv, Effect: effect}
		if j := strings.Index(kv, "="); j >= 0 {
			t.Key, t.Value = kv[:j], kv[j+1:]
		}
		out = append(out, t)
	}
	return out
}

// hydrateNodeSchedule loads the node's persisted cordon flag and taints: from the replicated
// ClusterFSM with consensus on, else from the local store. It then registers for replicated
// changes. Taints replace the configured initial taints only when some were stored (with
// consensus on, an empty replicated list keeps the configured ones); the cloud-broker taint is
// always kept.
func (n *NodeControl) hydrateNodeSchedule(store domain.ConfigStore) {
	if n.raft != nil {
		if cordoned, taints, found := n.raft.NodeSchedule(n.nodeName); found {
			n.applySchedule(cordoned, taints, len(taints) > 0)
		}
		n.raft.SetNodeScheduleObserver(func(nodeID string, cordoned bool, taints []string) {
			if nodeID != n.nodeName {
				return
			}
			n.mu.Lock()
			n.applyScheduleLocked(cordoned, taints, len(taints) > 0)
			formatted := formatTaints(n.taints)
			name, gossip := n.nodeName, n.gossip
			n.mu.Unlock()
			now := time.Now().UTC().UnixMilli()
			_ = gossip.Set("node."+name+".cordoned", cordoned, now, name)
			_ = gossip.Set("node."+name+".taints", formatted, now, name)
		})
		return
	}
	if store == nil {
		return
	}
	raw, found, err := store.GetConfigSection(context.Background(), localNodeScheduleSection)
	if err != nil || !found {
		return
	}
	var st localNodeSchedule
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	n.applySchedule(st.Cordoned, st.Taints, st.TaintsSet)
	n.taintsSet = st.TaintsSet
}

func (n *NodeControl) applySchedule(cordoned bool, taints []string, replaceTaints bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.applyScheduleLocked(cordoned, taints, replaceTaints)
}

func (n *NodeControl) applyScheduleLocked(cordoned bool, taints []string, replaceTaints bool) {
	n.cordoned = cordoned
	if replaceTaints {
		n.taints = domain.WithCloudBrokerTaint(parseTaintStrings(taints), n.cloudBroker)
	}
}

// cordonLocally sets the in-memory cordon flag and gossips it without persisting.
func (s *Service) cordonLocally(cordoned bool) {
	nc := s.nodeCtrl
	nc.mu.Lock()
	nc.cordoned = cordoned
	name, gossip := nc.nodeName, nc.gossip
	nc.mu.Unlock()
	_ = gossip.Set("node."+name+".cordoned", cordoned, time.Now().UTC().UnixMilli(), name)
}

// proposeNodeSchedule commits a cordon or taint command through Raft: proposed on the leader
// or forwarded to it with the ClusterFSM, else (legacy coordination state machine, which has
// no checked results) proposed directly, which only the leader can do.
func (s *Service) proposeNodeSchedule(ctx context.Context, raftNode domain.ClusterCoordinator, cmd rootdomain.CoordinationCommand) error {
	if raftNode.StateReader() == nil {
		_, err := raftNode.Propose(ctx, cmd)
		return err
	}
	return raftNode.ProposeOrForward(ctx, s.peerHTTP, cmd)
}
