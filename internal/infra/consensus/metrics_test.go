// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gatherRaft(t *testing.T, node *RaftNode) map[string]*dto.MetricFamily {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(NewPrometheusCollector(node)); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]*dto.MetricFamily{}
	for _, mf := range mfs {
		out[mf.GetName()] = mf
	}
	return out
}

func metricValue(t *testing.T, fams map[string]*dto.MetricFamily, name, label, value string) float64 {
	t.Helper()
	mf, ok := fams[name]
	if !ok {
		t.Fatalf("metric family %s missing", name)
	}
	for _, m := range mf.GetMetric() {
		match := label == ""
		for _, lp := range m.GetLabel() {
			if lp.GetName() == label && lp.GetValue() == value {
				match = true
			}
		}
		if !match {
			continue
		}
		if g := m.GetGauge(); g != nil {
			return g.GetValue()
		}
		return m.GetCounter().GetValue()
	}
	t.Fatalf("metric %s{%s=%q} missing", name, label, value)
	return 0
}

func TestPrometheusCollector_RaftMetrics(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	peers := []PeerConfig{
		{ID: "node1", Role: RoleVoter},
		{ID: "node2", Role: RoleVoter},
		{ID: "witness", Role: RoleWitness},
		{ID: "laptop1", Role: RoleNonVoter},
	}
	dir := t.TempDir()
	mk := func(id string, role NodeRole) *RaftNode {
		n, err := NewRaftNode(RaftConfig{
			ID: id, Role: role, Peers: peers,
			DBPath:    filepath.Join(dir, id+".db"),
			Transport: net.TransportFor(id),
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		net.Register(n)
		return n
	}
	n1 := mk("node1", RoleVoter)
	n2 := mk("node2", RoleVoter)
	wit := mk("witness", RoleWitness)
	mk("laptop1", RoleNonVoter)
	ctx := context.Background()

	before := gatherRaft(t, n1)
	if got := metricValue(t, before, "nexus_raft_is_leader", "", ""); got != 0 {
		t.Fatalf("is_leader before election = %v, want 0", got)
	}
	if got := metricValue(t, before, "nexus_raft_elections_total", "", ""); got != 0 {
		t.Fatalf("elections before election = %v, want 0", got)
	}

	if won, err := n1.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "job-1"}); err != nil {
		t.Fatalf("Propose: %v", err)
	}

	fams := gatherRaft(t, n1)
	for _, name := range []string{
		"nexus_raft_term", "nexus_raft_is_leader", "nexus_raft_commit_index", "nexus_raft_applied_index",
		"nexus_raft_peers_total", "nexus_raft_peer_reachable", "nexus_raft_elections_total", "nexus_raft_send_errors_total",
	} {
		if _, ok := fams[name]; !ok {
			t.Errorf("metric family %s missing", name)
		}
	}
	if got := metricValue(t, fams, "nexus_raft_is_leader", "", ""); got != 1 {
		t.Fatalf("leader is_leader = %v, want 1", got)
	}
	if got := metricValue(t, gatherRaft(t, n2), "nexus_raft_is_leader", "", ""); got != 0 {
		t.Fatalf("follower is_leader = %v, want 0", got)
	}
	if got := metricValue(t, fams, "nexus_raft_elections_total", "", ""); got != 1 {
		t.Fatalf("elections after one election = %v, want 1", got)
	}
	if got := metricValue(t, fams, "nexus_raft_term", "", ""); got < 1 {
		t.Fatalf("term = %v, want >= 1", got)
	}
	commit := metricValue(t, fams, "nexus_raft_commit_index", "", "")
	if applied := metricValue(t, fams, "nexus_raft_applied_index", "", ""); commit == 0 || applied != commit {
		t.Fatalf("commit/applied = %v/%v, want equal and > 0", commit, applied)
	}
	for role, want := range map[string]float64{"voter": 2, "witness": 1, "non_voter": 1} {
		if got := metricValue(t, fams, "nexus_raft_peers_total", "role", role); got != want {
			t.Errorf("peers_total{role=%s} = %v, want %v", role, got, want)
		}
	}
	if got := metricValue(t, fams, "nexus_raft_peer_reachable", "peer", "node2"); got != 1 {
		t.Fatalf("node2 reachable = %v, want 1", got)
	}
	if _, ok := n1.Metrics().PeerReachable["node1"]; ok {
		t.Fatal("PeerReachable must not list the node itself")
	}
	if got := metricValue(t, fams, "nexus_raft_send_errors_total", "peer", "node2"); got != 0 {
		t.Fatalf("node2 send errors = %v, want 0", got)
	}
	if wf := gatherRaft(t, wit); metricValue(t, wf, "nexus_raft_elections_total", "", "") != 0 {
		t.Fatal("witness must never count an election")
	}

	// Peer failure: sends to node2 fail, so it turns unreachable and its error counter grows.
	net.Isolate("node2")
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "job-2"}); err != nil {
		t.Fatalf("Propose with node2 isolated: %v", err)
	}
	fams = gatherRaft(t, n1)
	if got := metricValue(t, fams, "nexus_raft_peer_reachable", "peer", "node2"); got != 0 {
		t.Fatalf("isolated node2 reachable = %v, want 0", got)
	}
	errs := metricValue(t, fams, "nexus_raft_send_errors_total", "peer", "node2")
	if errs < 1 {
		t.Fatalf("node2 send errors = %v, want >= 1", errs)
	}
	if got := metricValue(t, fams, "nexus_raft_peer_reachable", "peer", "witness"); got != 1 {
		t.Fatalf("witness reachable = %v, want 1", got)
	}

	// Recovery: the next successful send marks node2 reachable again; the counter never drops.
	net.Reconnect("node2")
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpEnqueueJob, JobID: "job-3"}); err != nil {
		t.Fatalf("Propose after reconnect: %v", err)
	}
	for range 5 {
		n1.Tick(ctx)
	}
	fams = gatherRaft(t, n1)
	if got := metricValue(t, fams, "nexus_raft_peer_reachable", "peer", "node2"); got != 1 {
		t.Fatalf("recovered node2 reachable = %v, want 1", got)
	}
	if got := metricValue(t, fams, "nexus_raft_send_errors_total", "peer", "node2"); got < errs {
		t.Fatalf("node2 send errors dropped from %v to %v", errs, got)
	}
}

func TestMetrics_SingleVoterElectionCounted(t *testing.T) {
	t.Parallel()
	n, err := NewRaftNode(RaftConfig{
		ID: "solo", Role: RoleVoter, Peers: []PeerConfig{{ID: "solo", Role: RoleVoter}},
		DBPath: filepath.Join(t.TempDir(), "solo.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if won, err := n.StartElection(context.Background()); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	m := n.Metrics()
	if !m.IsLeader || m.ElectionsTotal != 1 {
		t.Fatalf("single voter metrics = %+v, want leader with 1 election", m)
	}
	if len(m.PeerReachable) != 0 || m.PeersByRole[RoleVoter] != 1 {
		t.Fatalf("single voter peers = %+v", m)
	}
}
