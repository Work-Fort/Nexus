// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/raft/v3/raftpb"
)

func TestRaft_SQLitePersistenceAndRestartRecovery(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	peers := []PeerConfig{
		{ID: "n1", Role: RoleVoter},
		{ID: "n2", Role: RoleVoter},
		{ID: "witness", Role: RoleWitness},
	}

	net := NewInMemNetwork()
	openNode := func(id string, role NodeRole) *RaftNode {
		node, err := NewRaftNode(RaftConfig{
			ID:            id,
			Role:          role,
			Peers:         peers,
			DBPath:        filepath.Join(dir, id+".db"),
			UseClusterFSM: true,
			Transport:     net.TransportFor(id),
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		net.Register(node)
		return node
	}

	n1 := openNode("n1", RoleVoter)
	n2 := openNode("n2", RoleVoter)
	wit := openNode("witness", RoleWitness)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	won, err := n1.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("n1 StartElection = (%v, %v)", won, err)
	}

	nodePayload, _ := json.Marshal(ClusterNodeRecord{
		ID: "n1", RaftID: 1, Role: RoleVoter, Addr: "http://n1:8377",
		Labels: map[string]string{"tier": "primary"},
	})
	vmPayload, _ := json.Marshal(ClusterVMRecord{
		ID: "vm-01", NodeID: "n1", Name: "alpha", State: "running",
		Image: "docker.io/library/alpine:latest", Runtime: "io.containerd.kata.v2", IP: "10.0.1.5",
	})
	drivePayload, _ := json.Marshal(ClusterDriveRecord{
		ID: "drv-01", NodeID: "n1", Name: "data", SizeBytes: 10 << 30, MountPath: "/data", VMID: "vm-01",
	})
	cfgPayload := json.RawMessage(`{"ttl":"24h"}`)
	kvPayload := json.RawMessage(`{"holder":"n1","epoch":3}`)

	cmds := []CoordinationCommand{
		{Op: OpUpsertNode, NodeID: "n1", Payload: nodePayload},
		{Op: OpUpsertVM, Key: "vm-01", NodeID: "n1", Payload: vmPayload},
		{Op: OpUpsertDrive, Key: "drv-01", NodeID: "n1", Payload: drivePayload},
		{Op: OpEnqueueJob, JobID: "job-77"},
		{Op: OpAssignJob, JobID: "job-77", NodeID: "n2"},
		{Op: OpSetConfig, Key: "caches", Payload: cfgPayload},
		{Op: OpSetKV, Key: "lease", Payload: kvPayload},
	}
	for _, cmd := range cmds {
		if _, err := n1.Propose(ctx, cmd); err != nil {
			t.Fatalf("Propose(%s): %v", cmd.Op, err)
		}
	}

	// Verify replication before shutdown.
	for _, node := range []*RaftNode{n1, n2, wit} {
		vm, ok, err := node.ClusterFSM().VM("vm-01")
		if err != nil || !ok || vm.NodeID != "n1" || vm.Name != "alpha" {
			t.Fatalf("node %s VM(vm-01) = (%+v, %v, %v)", node.ID(), vm, ok, err)
		}
		_ = node.Close()
	}

	// Reopen all 3 nodes from SQLite DBs on disk and verify zero data loss.
	net2 := NewInMemNetwork()
	reopen := func(id string, role NodeRole) *RaftNode {
		node, err := NewRaftNode(RaftConfig{
			ID:            id,
			Role:          role,
			Peers:         peers,
			DBPath:        filepath.Join(dir, id+".db"),
			UseClusterFSM: true,
			Transport:     net2.TransportFor(id),
		})
		if err != nil {
			t.Fatalf("reopen NewRaftNode(%s): %v", id, err)
		}
		net2.Register(node)
		return node
	}
	rn1 := reopen("n1", RoleVoter)
	defer func() { _ = rn1.Close() }()
	rn2 := reopen("n2", RoleVoter)
	defer func() { _ = rn2.Close() }()
	rwit := reopen("witness", RoleWitness)
	defer func() { _ = rwit.Close() }()

	for _, node := range []*RaftNode{rn1, rn2, rwit} {
		fsm := node.ClusterFSM()
		if rec, ok, err := fsm.Node("n1"); err != nil || !ok || rec.Labels["tier"] != "primary" {
			t.Fatalf("%s Node(n1) after restart = (%+v, %v, %v)", node.ID(), rec, ok, err)
		}
		if vm, ok, err := fsm.VM("vm-01"); err != nil || !ok || vm.IP != "10.0.1.5" {
			t.Fatalf("%s VM after restart = (%+v, %v, %v)", node.ID(), vm, ok, err)
		}
		if drv, ok, err := fsm.Drive("drv-01"); err != nil || !ok || drv.VMID != "vm-01" {
			t.Fatalf("%s Drive after restart = (%+v, %v, %v)", node.ID(), drv, ok, err)
		}
		if job, ok := fsm.Job("job-77"); !ok || job.AssignedNode != "n2" {
			t.Fatalf("%s Job after restart = (%+v, %v)", node.ID(), job, ok)
		}
		if cfg, ok, err := fsm.ConfigSection("caches"); err != nil || !ok || string(cfg.Body) == "" {
			t.Fatalf("%s Config after restart = (%+v, %v, %v)", node.ID(), cfg, ok, err)
		}
		if kv, ok, err := fsm.KV("lease"); err != nil || !ok || len(kv) == 0 {
			t.Fatalf("%s KV after restart = (%s, %v, %v)", node.ID(), kv, ok, err)
		}
	}
}

func TestRaft_SnapshotCompactionAndLearnerCatchUp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	peers := []PeerConfig{
		{ID: "n1", Role: RoleVoter},
		{ID: "n2", Role: RoleVoter},
		{ID: "laptop", Role: RoleNonVoter},
	}

	net := NewInMemNetwork()
	mk := func(id string, role NodeRole) *RaftNode {
		node, err := NewRaftNode(RaftConfig{
			ID:               id,
			Role:             role,
			Peers:            peers,
			DBPath:           filepath.Join(dir, id+".db"),
			UseClusterFSM:    true,
			SnapshotInterval: 5,
			Transport:        net.TransportFor(id),
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		net.Register(node)
		return node
	}

	n1 := mk("n1", RoleVoter)
	defer func() { _ = n1.Close() }()
	n2 := mk("n2", RoleVoter)
	defer func() { _ = n2.Close() }()
	lap := mk("laptop", RoleNonVoter)
	defer func() { _ = lap.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	won, err := n1.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}

	// Disconnect learner before proposals; SnapshotInterval=5 will compact older entries on n1.
	net.Isolate("laptop")
	for i := range 20 {
		vmPayload, _ := json.Marshal(ClusterVMRecord{
			ID:     "vm-" + string(rune('a'+i)),
			NodeID: "n1",
			Name:   "vm-" + string(rune('a'+i)),
			State:  "running",
		})
		if _, err := n1.Propose(ctx, CoordinationCommand{
			Op:      OpUpsertVM,
			Key:     "vm-" + string(rune('a'+i)),
			NodeID:  "n1",
			Payload: vmPayload,
		}); err != nil {
			t.Fatalf("Propose vm %d: %v", i, err)
		}
	}

	// Reconnect learner and drive leader heartbeats so InstallSnapshot catches up compacted history.
	net.Reconnect("laptop")
	for range 15 {
		n1.Tick(ctx)
	}

	vms, err := lap.ClusterFSM().VMs("n1")
	if err != nil {
		t.Fatalf("laptop VMs: %v", err)
	}
	if len(vms) != 20 {
		t.Fatalf("laptop caught up %d VMs after snapshot compaction, want 20", len(vms))
	}
}

func TestRaft_DynamicMembershipAndHTTPAsyncCluster(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Spin up real HTTP servers for 2 voters + 1 witness + dynamically joined learner.
	type srvNode struct {
		id   string
		role NodeRole
		srv  *httptest.Server
		node *RaftNode
	}

	nodes := make(map[string]*srvNode)
	muxes := map[string]*http.ServeMux{
		"v1": http.NewServeMux(),
		"v2": http.NewServeMux(),
		"w1": http.NewServeMux(),
		"l1": http.NewServeMux(),
	}
	for id, mux := range muxes {
		s := httptest.NewServer(mux)
		defer s.Close()
		nodes[id] = &srvNode{id: id, srv: s}
	}

	initialPeers := []PeerConfig{
		{ID: "v1", Addr: nodes["v1"].srv.URL, Role: RoleVoter},
		{ID: "v2", Addr: nodes["v2"].srv.URL, Role: RoleVoter},
		{ID: "w1", Addr: nodes["w1"].srv.URL, Role: RoleWitness},
	}

	for _, entry := range []struct {
		id    string
		role  NodeRole
		peers []PeerConfig
	}{
		{"v1", RoleVoter, initialPeers},
		{"v2", RoleVoter, initialPeers},
		{"w1", RoleWitness, initialPeers},
		{"l1", RoleNonVoter, append(append([]PeerConfig(nil), initialPeers...), PeerConfig{ID: "l1", RaftID: 4, Addr: nodes["l1"].srv.URL, Role: RoleNonVoter})},
	} {
		rn, err := NewRaftNode(RaftConfig{
			ID:            entry.id,
			Role:          entry.role,
			Peers:         entry.peers,
			DBPath:        filepath.Join(dir, entry.id+".db"),
			UseClusterFSM: true,
			RPCTimeout:    3 * time.Second,
			Transport: &HTTPTransport{
				Client: &http.Client{Timeout: 3 * time.Second},
			},
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", entry.id, err)
		}
		defer func(n *RaftNode) { _ = n.Close() }(rn)
		nodes[entry.id].node = rn
		muxes[entry.id].Handle("/", rn.Handler())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Start periodic Raft ticks to mirror daemon runConsensusTick.
	for _, sn := range nodes {
		n := sn.node
		go func() {
			t := time.NewTicker(40 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					n.Tick(ctx)
				}
			}
		}()
	}

	won, err := nodes["v1"].node.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("v1 HTTP StartElection = (%v, %v)", won, err)
	}

	// Verify LeaderAddr on follower and leader.
	lid, laddr, isLead := nodes["v2"].node.LeaderAddr()
	for i := 0; i < 200 && lid == ""; i++ { // async dispatch: followers learn the leader shortly after the win
		time.Sleep(10 * time.Millisecond)
		lid, laddr, isLead = nodes["v2"].node.LeaderAddr()
	}
	if lid != "v1" || laddr != nodes["v1"].srv.URL || isLead {
		t.Fatalf("v2 LeaderAddr = (%q, %q, %v), want (v1, %q, false)", lid, laddr, isLead, nodes["v1"].srv.URL)
	}

	// Leadership can move between v1 and v2 under load (CheckQuorum, slow HTTP delivery), so each
	// leader-only call below runs on whichever voter leads now and retries on ErrNotLeader until
	// the test deadline. Every retried call is idempotent: register/add/promote rewrite the same
	// record and Raft ID, and removal marks an already-removed node removed again.
	onLeader := func(what string, fn func(*RaftNode) error) *RaftNode {
		t.Helper()
		var lastErr error
		for ctx.Err() == nil {
			var leader *RaftNode
			for _, id := range []string{"v1", "v2"} {
				if _, _, isLead := nodes[id].node.LeaderAddr(); isLead {
					leader = nodes[id].node
					break
				}
			}
			if leader == nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			lastErr = fn(leader)
			if lastErr == nil {
				return leader
			}
			if !errors.Is(lastErr, ErrNotLeader) {
				t.Fatalf("%s: %v", what, lastErr)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: no stable leader before the deadline (last error: %v)", what, lastErr)
		return nil
	}

	// Propose across HTTP async cluster and confirm commit returns cleanly.
	onLeader("Propose over HTTP", func(n *RaftNode) error {
		_, err := n.Propose(ctx, CoordinationCommand{Op: OpSetCordon, NodeID: "v2", Cordoned: true})
		return err
	})
	// Quorum of 2 ({v1, w1}) can commit before v2 receives the follow-up commit heartbeat.
	deadline := time.Now().Add(2 * time.Second)
	for !nodes["v2"].node.ClusterFSM().IsCordoned("v2") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !nodes["v2"].node.ClusterFSM().IsCordoned("v2") {
		t.Fatal("v2 did not replicate cordon state over HTTP")
	}

	// Dynamically add learner l1, promote it to voter, verify peers, then remove it.
	l1Peer := PeerConfig{ID: "l1", RaftID: 4, Addr: nodes["l1"].srv.URL, Role: RoleNonVoter}
	onLeader("AddLearner(l1)", func(n *RaftNode) error { return n.AddLearner(ctx, l1Peer) })
	leader := onLeader("PromoteLearner(l1)", func(n *RaftNode) error {
		return n.PromoteLearner(ctx, PeerConfig{ID: "l1", RaftID: 4, Addr: nodes["l1"].srv.URL, Role: RoleVoter})
	})
	peers := leader.Peers()
	if len(peers) != 4 {
		t.Fatalf("expected 4 peers after AddLearner+PromoteLearner, got %d: %+v", len(peers), peers)
	}
	leader = onLeader("RemoveNode(l1)", func(n *RaftNode) error { return n.RemoveNode(ctx, "l1") })
	if len(leader.Peers()) != 3 {
		t.Fatalf("expected 3 peers after RemoveNode(l1), got %+v", leader.Peers())
	}

	netPayload, _ := json.Marshal(ClusterNetworkRecord{
		ID:            "net-cluster-1",
		NodeID:        "v1",
		Name:          "vpc-prod",
		CIDR:          "10.90.0.0/24",
		Gateway:       "10.90.0.1",
		BridgeName:    "nxv-netcl1",
		Isolation:     "vpc",
		VPNExpose:     true,
		FirewallRules: json.RawMessage(`[{"id":"r1","direction":"ingress","action":"allow","protocol":"tcp","port":443,"priority":10}]`),
	})
	onLeader("Propose OpUpsertNetwork", func(n *RaftNode) error {
		_, err := n.Propose(ctx, CoordinationCommand{
			Op:      OpUpsertNetwork,
			Key:     "net-cluster-1",
			NodeID:  "v1",
			Payload: netPayload,
		})
		return err
	})
	deadlineNet := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineNet) {
		if rec, ok, err := nodes["v2"].node.ClusterFSM().GetNetwork("net-cluster-1"); err == nil && ok && rec.Name == "vpc-prod" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	rec, ok, err := nodes["v2"].node.ClusterFSM().GetNetwork("net-cluster-1")
	if err != nil || !ok || !rec.VPNExpose || rec.CIDR != "10.90.0.0/24" {
		t.Fatalf("v2 GetNetwork = (%+v, %v, %v)", rec, ok, err)
	}
	snapBytes, err := nodes["v2"].node.ClusterFSM().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	restoredFSM, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatalf("NewClusterFSM: %v", err)
	}
	defer restoredFSM.Close()
	if err := restoredFSM.Restore(snapBytes); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	nets, err := restoredFSM.ListNetworks()
	if err != nil || len(nets) != 1 || nets[0].ID != "net-cluster-1" {
		t.Fatalf("restored ListNetworks = (%+v, %v)", nets, err)
	}
}

func makeLegacyWitnessJSON(t *testing.T) []byte {
	t.Helper()
	entries := make([]*raftpb.Entry, 0, 44)
	entryType := raftpb.EntryNormal
	for idx := uint64(2); idx <= 45; idx++ {
		i := idx
		term := uint64(32)
		entries = append(entries, &raftpb.Entry{
			Term:  &term,
			Index: &i,
			Type:  &entryType,
		})
	}
	b, err := json.Marshal(legacyPersistedRaftState{
		HardState: &raftpb.HardState{
			Term:   u64(32),
			Vote:   u64(1),
			Commit: u64(45),
		},
		ConfState: &raftpb.ConfState{
			Voters: []uint64{1, 2, 3},
		},
		Entries: entries,
	})
	if err != nil {
		t.Fatalf("marshal legacy witness state: %v", err)
	}
	return b
}

func TestRaftNode_LegacyJSONMigrationAndRestart(t *testing.T) {
	t.Parallel()

	peers := []PeerConfig{
		{ID: "n1", RaftID: 1, Addr: "http://127.0.0.1:18377", Role: RoleVoter},
		{ID: "n2", RaftID: 2, Addr: "http://127.0.0.1:18378", Role: RoleVoter},
		{ID: "witness", RaftID: 3, Addr: "http://127.0.0.1:18379", Role: RoleWitness},
	}

	for _, tc := range []struct {
		name               string
		preBootstrapSQLite bool
	}{
		{name: "fresh_db", preBootstrapSQLite: false},
		{name: "existing_untouched_bootstrap_db", preBootstrapSQLite: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "raft-witness.db")
			legacyPath := filepath.Join(dir, "raft-witness-state.json")

			if tc.preBootstrapSQLite {
				// Simulate a failed pre-migration boot that left an untouched index=1 SQLite DB behind.
				stale, err := NewRaftNode(RaftConfig{
					ID:            "witness",
					Role:          RoleWitness,
					Peers:         peers,
					DBPath:        dbPath,
					UseClusterFSM: true,
				})
				if err != nil {
					t.Fatalf("seed bootstrap sqlite: %v", err)
				}
				if err := stale.Close(); err != nil {
					t.Fatalf("close bootstrap sqlite: %v", err)
				}
			}

			if err := os.WriteFile(legacyPath, makeLegacyWitnessJSON(t), 0o600); err != nil {
				t.Fatalf("write legacy state: %v", err)
			}

			rn, err := NewRaftNode(RaftConfig{
				ID:            "witness",
				Role:          RoleWitness,
				Peers:         peers,
				DBPath:        dbPath,
				UseClusterFSM: true,
			})
			if err != nil {
				t.Fatalf("NewRaftNode after legacy migration: %v", err)
			}

			term, isLeader, _, commitIdx := rn.Status()
			if term != 32 || isLeader || commitIdx != 45 {
				_ = rn.Close()
				t.Fatalf("migrated Status = (term=%d, leader=%v, commit=%d), want (32, false, 45)", term, isLeader, commitIdx)
			}

			msgType := raftpb.MsgHeartbeat
			if err := rn.Step(context.Background(), &raftpb.Message{
				Type:   &msgType,
				From:   u64(1),
				To:     u64(3),
				Term:   u64(32),
				Commit: u64(45),
			}); err != nil {
				_ = rn.Close()
				t.Fatalf("Step(MsgHeartbeat): %v", err)
			}

			srv := httptest.NewServer(rn.Handler())
			resp, err := srv.Client().Get(srv.URL + "/healthz")
			if err != nil {
				srv.Close()
				_ = rn.Close()
				t.Fatalf("GET /healthz: %v", err)
			}
			_ = resp.Body.Close()
			srv.Close()
			if resp.StatusCode != http.StatusOK {
				_ = rn.Close()
				t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
			}
			if err := rn.Close(); err != nil {
				t.Fatalf("close migrated node: %v", err)
			}

			// Verify legacy JSON remains untouched and subsequent restart reloads cleanly from SQLite.
			if _, err := os.Stat(legacyPath); err != nil {
				t.Fatalf("legacy json should be preserved: %v", err)
			}
			rn2, err := NewRaftNode(RaftConfig{
				ID:            "witness",
				Role:          RoleWitness,
				Peers:         peers,
				DBPath:        dbPath,
				UseClusterFSM: true,
			})
			if err != nil {
				t.Fatalf("reopen migrated sqlite: %v", err)
			}
			defer func() { _ = rn2.Close() }()
			term2, isLeader2, _, commitIdx2 := rn2.Status()
			if term2 != 32 || isLeader2 || commitIdx2 != 45 {
				t.Fatalf("reopened Status = (term=%d, leader=%v, commit=%d), want (32, false, 45)", term2, isLeader2, commitIdx2)
			}
		})
	}
}

func TestRaftNode_HeartbeatCommitExceedingLocalLogDoesNotPanicOrDeadlock(t *testing.T) {
	t.Parallel()

	peers := []PeerConfig{
		{ID: "n1", RaftID: 1, Addr: "http://127.0.0.1:18377", Role: RoleVoter},
		{ID: "n2", RaftID: 2, Addr: "http://127.0.0.1:18378", Role: RoleVoter},
		{ID: "witness", RaftID: 3, Addr: "http://127.0.0.1:18379", Role: RoleWitness},
	}

	rn, err := NewRaftNode(RaftConfig{
		ID:            "witness",
		Role:          RoleWitness,
		Peers:         peers,
		DBPath:        filepath.Join(t.TempDir(), "raft-witness.db"),
		UseClusterFSM: true,
	})
	if err != nil {
		t.Fatalf("NewRaftNode: %v", err)
	}
	defer func() { _ = rn.Close() }()

	msgType := raftpb.MsgHeartbeat
	if err := rn.Step(context.Background(), &raftpb.Message{
		Type:   &msgType,
		From:   u64(1),
		To:     u64(3),
		Term:   u64(32),
		Commit: u64(45),
	}); err != nil {
		t.Fatalf("Step(MsgHeartbeat ahead of local log): %v", err)
	}

	term, isLeader, _, commitIdx := rn.Status()
	if term != 32 || isLeader || commitIdx != 1 {
		t.Fatalf("Status = (term=%d, leader=%v, commit=%d), want (32, false, 1)", term, isLeader, commitIdx)
	}
}
