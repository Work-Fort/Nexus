// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"github.com/prometheus/client_golang/prometheus"
	"go.etcd.io/raft/v3"
)

// MetricsSnapshot is a point-in-time view of this node's Raft health, for metrics export.
type MetricsSnapshot struct {
	Term         uint64
	IsLeader     bool
	CommitIndex  uint64
	AppliedIndex uint64
	// PeersByRole counts the cluster members (this node included) by role. Every known role
	// is present, with zero when no member has it.
	PeersByRole map[NodeRole]int
	// PeerReachable reports, per remote peer ID, whether the last send to it succeeded.
	// A peer never sent to yet counts as reachable.
	PeerReachable map[string]bool
	// ElectionsTotal counts the campaigns this node has started.
	ElectionsTotal uint64
	// SendErrorsByPeer counts failed transport sends per remote peer ID.
	SendErrorsByPeer map[string]uint64
}

// Metrics returns a lock-safe snapshot of this node's Raft health.
func (n *RaftNode) Metrics() MetricsSnapshot {
	snap := MetricsSnapshot{
		PeersByRole:      map[NodeRole]int{RoleVoter: 0, RoleWitness: 0, RoleNonVoter: 0},
		PeerReachable:    map[string]bool{},
		SendErrorsByPeer: map[string]uint64{},
		ElectionsTotal:   n.electionsTotal.Load(),
	}

	n.mu.Lock()
	st := n.rn.BasicStatus()
	snap.Term = st.GetTerm()
	snap.IsLeader = st.RaftState == raft.StateLeader
	snap.CommitIndex = st.GetCommit()
	snap.AppliedIndex = n.lastApplied
	remote := make(map[uint64]string, len(n.peersByID))
	for rid, p := range n.peersByID {
		role := p.Role
		if role == "" {
			role = RoleVoter
		}
		snap.PeersByRole[role]++
		if rid != n.raftID {
			remote[rid] = p.ID
		}
	}
	n.mu.Unlock()

	n.logMu.Lock()
	for rid, name := range remote {
		snap.PeerReachable[name] = !n.unreachable[rid]
		snap.SendErrorsByPeer[name] = n.sendErrors[name]
	}
	n.logMu.Unlock()
	return snap
}

func isCampaignState(s raft.StateType) bool {
	return s == raft.StatePreCandidate || s == raft.StateCandidate
}

// trackElectionLocked counts each campaign this node starts. A campaign starts when the node
// enters pre-candidate or candidate from another state, when a candidate moves to a new term
// (a repeated vote round), or when the node becomes leader in a new term without being seen
// campaigning (a single-voter cluster wins in one step). Caller holds n.mu.
func (n *RaftNode) trackElectionLocked() {
	st := n.rn.BasicStatus()
	state, term := st.RaftState, st.GetTerm()
	if !n.elecInit {
		n.elecInit, n.elecState, n.elecTerm = true, state, term
		if isCampaignState(state) {
			n.electionsTotal.Add(1)
		}
		return
	}
	prevState, prevTerm := n.elecState, n.elecTerm
	n.elecState, n.elecTerm = state, term
	switch {
	case isCampaignState(state) && !isCampaignState(prevState):
		n.electionsTotal.Add(1)
	case state == raft.StateCandidate && prevState == raft.StateCandidate && term > prevTerm:
		n.electionsTotal.Add(1)
	case state == raft.StateLeader && !isCampaignState(prevState) && term > prevTerm:
		n.electionsTotal.Add(1)
	}
}

var (
	raftTermDesc = prometheus.NewDesc("nexus_raft_term",
		"Current Raft term of this node.", nil, nil)
	raftIsLeaderDesc = prometheus.NewDesc("nexus_raft_is_leader",
		"1 if this node is the Raft leader, 0 otherwise.", nil, nil)
	raftCommitIndexDesc = prometheus.NewDesc("nexus_raft_commit_index",
		"Highest Raft log index known to be committed.", nil, nil)
	raftAppliedIndexDesc = prometheus.NewDesc("nexus_raft_applied_index",
		"Highest Raft log index applied to this node's state machine.", nil, nil)
	raftPeersDesc = prometheus.NewDesc("nexus_raft_peers_total",
		"Cluster members (this node included) by Raft role.", []string{"role"}, nil)
	raftPeerReachableDesc = prometheus.NewDesc("nexus_raft_peer_reachable",
		"1 if the last Raft send to the peer succeeded, 0 if it failed.", []string{"peer"}, nil)
	raftElectionsDesc = prometheus.NewDesc("nexus_raft_elections_total",
		"Raft campaigns started by this node.", nil, nil)
	raftSendErrorsDesc = prometheus.NewDesc("nexus_raft_send_errors_total",
		"Failed Raft message sends per peer.", []string{"peer"}, nil)
)

type raftCollector struct {
	node *RaftNode
}

// NewPrometheusCollector exports the node's Raft health as nexus_raft_* metrics.
func NewPrometheusCollector(node *RaftNode) prometheus.Collector {
	return raftCollector{node: node}
}

func (c raftCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- raftTermDesc
	ch <- raftIsLeaderDesc
	ch <- raftCommitIndexDesc
	ch <- raftAppliedIndexDesc
	ch <- raftPeersDesc
	ch <- raftPeerReachableDesc
	ch <- raftElectionsDesc
	ch <- raftSendErrorsDesc
}

func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (c raftCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.node.Metrics()
	ch <- prometheus.MustNewConstMetric(raftTermDesc, prometheus.GaugeValue, float64(s.Term))
	ch <- prometheus.MustNewConstMetric(raftIsLeaderDesc, prometheus.GaugeValue, boolGauge(s.IsLeader))
	ch <- prometheus.MustNewConstMetric(raftCommitIndexDesc, prometheus.GaugeValue, float64(s.CommitIndex))
	ch <- prometheus.MustNewConstMetric(raftAppliedIndexDesc, prometheus.GaugeValue, float64(s.AppliedIndex))
	for role, count := range s.PeersByRole {
		ch <- prometheus.MustNewConstMetric(raftPeersDesc, prometheus.GaugeValue, float64(count), string(role))
	}
	for peer, ok := range s.PeerReachable {
		ch <- prometheus.MustNewConstMetric(raftPeerReachableDesc, prometheus.GaugeValue, boolGauge(ok), peer)
	}
	ch <- prometheus.MustNewConstMetric(raftElectionsDesc, prometheus.CounterValue, float64(s.ElectionsTotal))
	for peer, count := range s.SendErrorsByPeer {
		ch <- prometheus.MustNewConstMetric(raftSendErrorsDesc, prometheus.CounterValue, float64(count), peer)
	}
}
