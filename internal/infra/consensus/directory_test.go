// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.etcd.io/raft/v3/raftpb"
)

func applyCmd(t *testing.T, fsm *ClusterFSM, cmd CoordinationCommand) error {
	t.Helper()
	return applyResult(t, fsm, cmd)
}

func registerCmd(t *testing.T, rec ClusterNodeRecord, floor uint64) CoordinationCommand {
	t.Helper()
	raw, err := json.Marshal(RegisterNodePayload{Node: rec, MinRaftID: floor})
	if err != nil {
		t.Fatal(err)
	}
	return CoordinationCommand{Op: OpRegisterNode, NodeID: rec.ID, Payload: raw}
}

func mustNode(t *testing.T, fsm *ClusterFSM, id string) ClusterNodeRecord {
	t.Helper()
	rec, ok, err := fsm.Node(id)
	if err != nil || !ok {
		t.Fatalf("Node(%s) = (%+v, %v, %v)", id, rec, ok, err)
	}
	return rec
}

func newTestFSM(t *testing.T) *ClusterFSM {
	t.Helper()
	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsm.Close() })
	return fsm
}

func TestRegisterNode_AllocatesNeverReusedIDs(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)

	for _, id := range []string{"a", "b", "c"} {
		if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: id, Addr: "http://192.0.2.1:8377"}, 0)); err != nil {
			t.Fatalf("register %s: %v", id, err)
		}
	}
	if got := []uint64{mustNode(t, fsm, "a").RaftID, mustNode(t, fsm, "b").RaftID, mustNode(t, fsm, "c").RaftID}; got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("raft ids = %v, want [1 2 3]", got)
	}

	// The highest node leaves; its ID must not come back.
	if err := applyCmd(t, fsm, CoordinationCommand{Op: OpDeleteNode, NodeID: "c"}); err != nil {
		t.Fatal(err)
	}
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "d"}, 0)); err != nil {
		t.Fatal(err)
	}
	if rid := mustNode(t, fsm, "d").RaftID; rid != 4 {
		t.Fatalf("after removing c, d got raft id %d, want 4 (never reuse 3)", rid)
	}

	// A floor from the proposer covers members that predate the directory.
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "e"}, 10)); err != nil {
		t.Fatal(err)
	}
	if rid := mustNode(t, fsm, "e").RaftID; rid != 11 {
		t.Fatalf("e raft id = %d, want 11 (floor 10)", rid)
	}
	if c, _ := fsm.RaftIDCounter(); c != 11 {
		t.Fatalf("counter = %d, want 11", c)
	}

	// Re-registering keeps the ID and replaces the addresses.
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "a", Addr: "http://198.51.100.1:8377", FallbackAddrs: []string{"http://203.0.113.1:8377/"}, Zone: "home"}, 0)); err != nil {
		t.Fatal(err)
	}
	a := mustNode(t, fsm, "a")
	if a.RaftID != 1 || a.Addr != "http://198.51.100.1:8377" || len(a.FallbackAddrs) != 1 || a.FallbackAddrs[0] != "http://203.0.113.1:8377" || a.Zone != "home" {
		t.Fatalf("re-registered a = %+v", a)
	}
}

func TestRegisterNode_RejectsDuplicateAndChangedIDs(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "a", RaftID: 7}, 0)); err != nil {
		t.Fatal(err)
	}
	var ce *ConflictError
	err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "b", RaftID: 7}, 0))
	if !errors.As(err, &ce) || ce.Check != CheckRaftIDInUse {
		t.Fatalf("duplicate raft id err = %v, want %s", err, CheckRaftIDInUse)
	}
	if _, ok, _ := fsm.Node("b"); ok {
		t.Fatal("a refused registration must not write a record")
	}
	err = applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "a", RaftID: 8}, 0))
	if !errors.As(err, &ce) || ce.Check != CheckRaftIDMismatch {
		t.Fatalf("changed raft id err = %v, want %s", err, CheckRaftIDMismatch)
	}
	if rid := mustNode(t, fsm, "a").RaftID; rid != 7 {
		t.Fatalf("a raft id = %d, want 7", rid)
	}
	// Explicit IDs advance the counter, so the next allocation skips them.
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "c"}, 0)); err != nil {
		t.Fatal(err)
	}
	if rid := mustNode(t, fsm, "c").RaftID; rid != 8 {
		t.Fatalf("c raft id = %d, want 8", rid)
	}
	// The legacy upsert can't steal an ID either, and keeps a stored one it leaves empty.
	payload, _ := json.Marshal(ClusterNodeRecord{ID: "c", RaftID: 7})
	err = applyCmd(t, fsm, CoordinationCommand{Op: OpUpsertNode, NodeID: "c", Payload: payload})
	if !errors.As(err, &ce) || ce.Check != CheckRaftIDMismatch {
		t.Fatalf("upsert with another raft id err = %v", err)
	}
	payload, _ = json.Marshal(ClusterNodeRecord{ID: "c", Taints: []string{"x=y:NoSchedule"}})
	if err := applyCmd(t, fsm, CoordinationCommand{Op: OpUpsertNode, NodeID: "c", Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if c := mustNode(t, fsm, "c"); c.RaftID != 8 || len(c.Taints) != 1 {
		t.Fatalf("upsert lost the raft id: %+v", c)
	}
}

func TestRegisterNode_KeepsSchedulingFields(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	if err := applyCmd(t, fsm, CoordinationCommand{Op: OpSetTaints, NodeID: "a", Taints: []string{"gpu=yes:NoSchedule"}}); err != nil {
		t.Fatal(err)
	}
	if err := applyCmd(t, fsm, CoordinationCommand{Op: OpSetCordon, NodeID: "a", Cordoned: true}); err != nil {
		t.Fatal(err)
	}
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "a", Addr: "http://192.0.2.10:8377", Role: RoleNonVoter}, 0)); err != nil {
		t.Fatal(err)
	}
	a := mustNode(t, fsm, "a")
	if !a.Cordoned || len(a.Taints) != 1 || a.RaftID != 1 || a.Role != RoleNonVoter {
		t.Fatalf("register clobbered scheduling fields: %+v", a)
	}
}

func TestDirectory_SnapshotRestoreKeepsCounterAndAddresses(t *testing.T) {
	t.Parallel()
	src := newTestFSM(t)
	for _, id := range []string{"a", "b", "c"} {
		if err := applyCmd(t, src, registerCmd(t, ClusterNodeRecord{ID: id, Addr: "http://192.0.2.1:8377", FallbackAddrs: []string{"http://198.51.100.1:8377"}, Zone: "z"}, 0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyCmd(t, src, CoordinationCommand{Op: OpDeleteNode, NodeID: "c"}); err != nil {
		t.Fatal(err)
	}
	data, err := src.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	dst := newTestFSM(t)
	dst.TakeNodesDirty()
	if err := dst.Restore(data); err != nil {
		t.Fatal(err)
	}
	if !dst.TakeNodesDirty() {
		t.Fatal("restore must mark the directory changed")
	}
	b := mustNode(t, dst, "b")
	if b.RaftID != 2 || len(b.FallbackAddrs) != 1 || b.Zone != "z" {
		t.Fatalf("restored b = %+v", b)
	}
	if err := applyCmd(t, dst, registerCmd(t, ClusterNodeRecord{ID: "d"}, 0)); err != nil {
		t.Fatal(err)
	}
	if rid := mustNode(t, dst, "d").RaftID; rid != 4 {
		t.Fatalf("after restore, d got %d, want 4: the counter must survive snapshots", rid)
	}

	// A snapshot from before the counter existed still never hands out a recorded ID.
	old, _ := json.Marshal(raftSnapshotData{ClusterStateSnapshot: ClusterStateSnapshot{Nodes: []ClusterNodeRecord{{ID: "x", RaftID: 5, Role: RoleVoter}}}})
	legacy := newTestFSM(t)
	if err := legacy.Restore(old); err != nil {
		t.Fatal(err)
	}
	if err := applyCmd(t, legacy, registerCmd(t, ClusterNodeRecord{ID: "y"}, 0)); err != nil {
		t.Fatal(err)
	}
	if rid := mustNode(t, legacy, "y").RaftID; rid != 6 {
		t.Fatalf("legacy snapshot: y got %d, want 6", rid)
	}
}

func TestClusterFSM_UpgradesOldNodeTable(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	// The node table as an earlier release created it.
	if _, err := db.Exec(`CREATE TABLE cluster_nodes (
		id TEXT PRIMARY KEY, raft_id INTEGER NOT NULL DEFAULT 0, addr TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'voter', ephemeral INTEGER NOT NULL DEFAULT 0,
		labels_json TEXT NOT NULL DEFAULT '{}', taints_json TEXT NOT NULL DEFAULT '[]',
		cordoned INTEGER NOT NULL DEFAULT 0, draining INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
		INSERT INTO cluster_nodes(id, raft_id, addr) VALUES ('old', 2, 'http://192.0.2.2:8377');`); err != nil {
		t.Fatal(err)
	}
	fsm, err := NewClusterFSM(db)
	if err != nil {
		t.Fatalf("NewClusterFSM on an old table: %v", err)
	}
	rec := mustNode(t, fsm, "old")
	if rec.RaftID != 2 || rec.Addr != "http://192.0.2.2:8377" || rec.Zone != "" {
		t.Fatalf("upgraded record = %+v", rec)
	}
	// Opening twice is a no-op.
	if _, err := NewClusterFSM(db); err != nil {
		t.Fatalf("second open: %v", err)
	}
}

// addrNetwork routes Raft messages by the address the sender's peer table holds, so a test sees
// which address the transport really used.
type addrNetwork struct {
	mu       sync.Mutex
	byAddr   map[string]*RaftNode
	isolated map[string]bool
	sent     map[string]int // addr -> messages delivered
}

func newAddrNetwork() *addrNetwork {
	return &addrNetwork{byAddr: map[string]*RaftNode{}, isolated: map[string]bool{}, sent: map[string]int{}}
}

func (a *addrNetwork) listen(addr string, n *RaftNode) {
	a.mu.Lock()
	a.byAddr[addr] = n
	a.mu.Unlock()
}

func (a *addrNetwork) isolate(id string, v bool) {
	a.mu.Lock()
	a.isolated[id] = v
	a.mu.Unlock()
}

func (a *addrNetwork) sentTo(addr string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sent[addr]
}

func (a *addrNetwork) transport(sender string) RaftTransport {
	return addrTransport{net: a, sender: sender}
}

type addrTransport struct {
	net    *addrNetwork
	sender string
}

func (t addrTransport) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	t.net.mu.Lock()
	target, ok := t.net.byAddr[peer.Addr]
	blocked := t.net.isolated[t.sender] || (ok && t.net.isolated[target.ID()])
	if ok && !blocked {
		t.net.sent[peer.Addr]++
	}
	t.net.mu.Unlock()
	if !ok {
		return fmt.Errorf("nothing listens on %q (peer %s)", peer.Addr, peer.ID)
	}
	if blocked {
		return errors.New("partitioned")
	}
	return target.Step(ctx, msg)
}

func peerAddr(t *testing.T, n *RaftNode, id string) (PeerConfig, bool) {
	t.Helper()
	for _, p := range n.Peers() {
		if p.ID == id {
			return p, true
		}
	}
	return PeerConfig{}, false
}

func TestDirectory_DrivesPeerTableLiveAndAddsMembersWithFreshIDs(t *testing.T) {
	t.Parallel()
	net := newAddrNetwork()
	dir := t.TempDir()
	seeds := []PeerConfig{
		{ID: "n1", Addr: "http://192.0.2.1:8377", Role: RoleVoter},
		{ID: "n2", Addr: "http://192.0.2.2:8377", Role: RoleVoter},
		{ID: "n3", Addr: "http://192.0.2.3:8377", Role: RoleVoter},
	}
	var dirMu sync.Mutex
	dirSeen := map[string]int{}
	mk := func(id string, peers []PeerConfig, join bool) *RaftNode {
		n, err := NewRaftNode(RaftConfig{
			ID: id, Role: RoleVoter, Peers: peers, DBPath: filepath.Join(dir, id+".db"),
			Transport: net.transport(id), UseClusterFSM: true, Join: join,
			OnDirectoryChange: func(nodes []ClusterNodeRecord) {
				dirMu.Lock()
				dirSeen[id] = len(nodes)
				dirMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	n1, n2, n3 := mk("n1", seeds, false), mk("n2", seeds, false), mk("n3", seeds, false)
	for _, n := range []*RaftNode{n1, n2, n3} {
		p, _ := peerAddr(t, n, n.ID())
		net.listen(p.Addr, n)
	}
	ctx := context.Background()
	if won, err := n1.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}

	// Existing members get directory records with the IDs they already have.
	for _, n := range []*RaftNode{n1, n2, n3} {
		self, _ := peerAddr(t, n, n.ID())
		if err := n.EnsureDirectory(ctx, nil, self); err != nil && !errors.Is(err, ErrNoLeader) {
			t.Fatalf("EnsureDirectory(%s): %v", n.ID(), err)
		}
	}
	// Followers forward over HTTP, which this test doesn't run; the leader seeds them instead.
	if err := n1.EnsureDirectory(ctx, nil, seeds[0]); err != nil {
		t.Fatalf("leader EnsureDirectory: %v", err)
	}
	for _, id := range []string{"n1", "n2", "n3"} {
		rec := mustNode(t, n3.ClusterFSM(), id)
		want, _ := peerAddr(t, n1, id)
		if rec.RaftID != want.RaftID || rec.Addr != want.Addr {
			t.Fatalf("seeded record %s = %+v, want raft id %d addr %s", id, rec, want.RaftID, want.Addr)
		}
	}

	// n2 moves to a new address: one directory entry re-points every member, no restart.
	if _, err := n1.RegisterNode(ctx, ClusterNodeRecord{ID: "n2", Addr: "http://198.51.100.2:8377"}); err != nil {
		t.Fatalf("re-address n2: %v", err)
	}
	net.listen("http://198.51.100.2:8377", n2)
	for _, n := range []*RaftNode{n1, n3} {
		if p, _ := peerAddr(t, n, "n2"); p.Addr != "http://198.51.100.2:8377" {
			t.Fatalf("%s still sends n2 to %q", n.ID(), p.Addr)
		}
	}
	before := net.sentTo("http://198.51.100.2:8377")
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: "k", Payload: json.RawMessage(`1`)}); err != nil {
		t.Fatalf("propose after re-address: %v", err)
	}
	if net.sentTo("http://198.51.100.2:8377") == before {
		t.Fatal("the transport did not use n2's new address")
	}
	dirMu.Lock()
	seenN3 := dirSeen["n3"]
	dirMu.Unlock()
	if seenN3 != 3 {
		t.Fatalf("n3's directory listener saw %d nodes, want 3", seenN3)
	}

	// A learner added at run time gets a fresh ID from the counter and is reachable at once.
	if err := n1.AddLearner(ctx, PeerConfig{ID: "n4", Addr: "http://192.0.2.4:8377"}); err != nil {
		t.Fatalf("AddLearner n4: %v", err)
	}
	n4rec := mustNode(t, n1.ClusterFSM(), "n4")
	if n4rec.RaftID != 4 {
		t.Fatalf("n4 raft id = %d, want 4", n4rec.RaftID)
	}
	if p, ok := peerAddr(t, n3, "n4"); !ok || p.Addr != "http://192.0.2.4:8377" || p.RaftID != 4 {
		t.Fatalf("n3 peer table lacks n4: %+v", p)
	}
	if err := n1.RemoveNode(ctx, "n4"); err != nil {
		t.Fatalf("RemoveNode n4: %v", err)
	}
	if rec := mustNode(t, n3.ClusterFSM(), "n4"); !rec.Removed {
		t.Fatalf("n3's record of n4 = %+v, want removed", rec)
	}
	if _, ok := peerAddr(t, n3, "n4"); ok {
		t.Fatal("n3 still has n4 as a peer")
	}
	for _, rec := range n3.Directory() {
		if rec.ID == "n4" {
			t.Fatal("n3 still lists n4 in the directory")
		}
	}
	if !n3.RemovedNodes()["n4"] {
		t.Fatal("n3 does not report n4 removed")
	}
	if err := n1.AddLearner(ctx, PeerConfig{ID: "n5", Addr: "http://192.0.2.5:8377"}); err != nil {
		t.Fatalf("AddLearner n5: %v", err)
	}
	if rid := mustNode(t, n1.ClusterFSM(), "n5").RaftID; rid != 5 {
		t.Fatalf("n5 raft id = %d, want 5: the removed node's 4 must never be reused", rid)
	}
	var ce *ConflictError
	if err := n1.AddLearner(ctx, PeerConfig{ID: "n6", RaftID: 5, Addr: "http://192.0.2.6:8377"}); !errors.As(err, &ce) || ce.Check != CheckRaftIDInUse {
		t.Fatalf("AddLearner with a taken raft id err = %v", err)
	}

	// The joiner starts with no state and only a seed: membership, IDs and every address come
	// from the leader after compaction forces a snapshot.
	if err := n1.CompactNow(); err != nil {
		t.Fatal(err)
	}
	n5 := mk("n5", []PeerConfig{{ID: "n5", RaftID: 5, Addr: "http://192.0.2.5:8377", Role: RoleNonVoter}, seeds[0]}, true)
	net.listen("http://192.0.2.5:8377", n5)
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: "k", Payload: json.RawMessage(`2`)}); err != nil {
		t.Fatalf("propose for joiner: %v", err)
	}
	for range 5 {
		n1.Tick(ctx)
	}
	if v, ok, _ := n5.ClusterFSM().KV("k"); !ok || string(v) != "2" {
		t.Fatalf("joiner state = %s, %v", v, ok)
	}
	for _, id := range []string{"n1", "n2", "n3"} {
		want, _ := peerAddr(t, n1, id)
		got, ok := peerAddr(t, n5, id)
		if !ok || got.Addr != want.Addr || got.RaftID != want.RaftID {
			t.Fatalf("joiner peer %s = %+v, want %+v (rebuilt from the snapshot's directory)", id, got, want)
		}
	}
	if n5.RaftID() != 5 {
		t.Fatalf("joiner raft id = %d", n5.RaftID())
	}
}

func TestDirectory_RestartKeepsIDsAndAppliesConfigAddress(t *testing.T) {
	t.Parallel()
	net := newAddrNetwork()
	dir := t.TempDir()
	seeds := []PeerConfig{
		{ID: "n1", Addr: "http://192.0.2.1:8377"},
		{ID: "n2", Addr: "http://192.0.2.2:8377"},
		{ID: "n3", Addr: "http://192.0.2.3:8377"},
	}
	mk := func(id string, peers []PeerConfig) *RaftNode {
		n, err := NewRaftNode(RaftConfig{
			ID: id, Role: RoleVoter, Peers: peers, DBPath: filepath.Join(dir, id+".db"),
			Transport: net.transport(id), UseClusterFSM: true,
		})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		return n
	}
	n1, n2, n3 := mk("n1", seeds), mk("n2", seeds), mk("n3", seeds)
	for i, n := range []*RaftNode{n1, n2, n3} {
		net.listen(seeds[i].Addr, n)
	}
	ctx := context.Background()
	if won, err := n1.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	if _, err := n1.Propose(ctx, CoordinationCommand{Op: OpSetKV, Key: "k", Payload: json.RawMessage(`1`)}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint64{}
	for _, p := range n3.Peers() {
		ids[p.ID] = p.RaftID
	}
	_ = n3.Close()

	// n3 restarts from the same raft.db with n2's address changed in its config.
	moved := []PeerConfig{seeds[0], {ID: "n2", Addr: "http://198.51.100.2:8377"}, seeds[2]}
	n3b := mk("n3", moved)
	defer func() { _ = n3b.Close() }()
	if n3b.RaftID() != ids["n3"] {
		t.Fatalf("restarted raft id = %d, want %d", n3b.RaftID(), ids["n3"])
	}
	for _, p := range n3b.Peers() {
		if p.RaftID != ids[p.ID] {
			t.Fatalf("restart changed %s's raft id to %d (was %d)", p.ID, p.RaftID, ids[p.ID])
		}
	}
	if p, _ := peerAddr(t, n3b, "n2"); p.Addr != "http://198.51.100.2:8377" {
		t.Fatalf("config address not applied on restart: %+v", p)
	}
	if v, ok, _ := n3b.ClusterFSM().KV("k"); !ok || string(v) != "1" {
		t.Fatalf("restarted state lost: %s %v", v, ok)
	}
	_ = n1.Close()
	_ = n2.Close()
}

func TestProposeChecked_ReturnsConflict(t *testing.T) {
	t.Parallel()
	net := NewInMemNetwork()
	n, err := NewRaftNode(RaftConfig{ID: "solo", Role: RoleVoter, Transport: net.TransportFor("solo"), UseClusterFSM: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	net.Register(n)
	ctx := context.Background()
	if won, err := n.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	if _, err := n.RegisterNode(ctx, ClusterNodeRecord{ID: "x", RaftID: 9}); err != nil {
		t.Fatal(err)
	}
	cmd, _ := n.RegisterNodeCommand(ClusterNodeRecord{ID: "y", RaftID: 9})
	err = n.ProposeChecked(ctx, cmd)
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Check != CheckRaftIDInUse || !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want raft_id_in_use conflict", err)
	}
	if !strings.Contains(err.Error(), "raft id 9") {
		t.Fatalf("detail missing: %v", err)
	}
}

func TestForwardToLeader_DecodesConflict(t *testing.T) {
	t.Parallel()
	var got CoordinationCommand
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != SyncPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(ConflictError{Check: CheckNameExists, VMID: "vm-1"})
	}))
	defer srv.Close()
	err := ForwardToLeader(context.Background(), srv.Client(), srv.URL, CoordinationCommand{Op: OpRegisterNode, RequestID: "r1"})
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Check != CheckNameExists || ce.VMID != "vm-1" {
		t.Fatalf("err = %v", err)
	}
	if got.RequestID != "r1" {
		t.Fatalf("request id not forwarded: %+v", got)
	}
}

func TestDirectory_RemovedIDsStayRetired(t *testing.T) {
	t.Parallel()
	fsm := newTestFSM(t)
	for _, id := range []string{"a", "b"} {
		if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: id, Addr: "http://192.0.2.1:8377", Zone: "z"}, 0)); err != nil {
			t.Fatal(err)
		}
	}
	del := CoordinationCommand{Op: OpDeleteNode, NodeID: "b"}
	if err := applyCmd(t, fsm, del); err != nil {
		t.Fatal(err)
	}
	b := mustNode(t, fsm, "b")
	if !b.Removed || b.RaftID != 2 || b.Addr != "" || b.Zone != "" {
		t.Fatalf("removed b = %+v", b)
	}
	if live, _ := fsm.Nodes(); len(live) != 1 || live[0].ID != "a" {
		t.Fatalf("live nodes = %+v", live)
	}

	// The old ID is refused for the same name and for another, however the request is made.
	payload, _ := json.Marshal(ClusterNodeRecord{ID: "b", RaftID: 2})
	member, _ := json.Marshal(RegisterNodePayload{Node: ClusterNodeRecord{ID: "b", RaftID: 2}, Member: true})
	for name, cmd := range map[string]CoordinationCommand{
		"register same":  registerCmd(t, ClusterNodeRecord{ID: "b", RaftID: 2}, 0),
		"register other": registerCmd(t, ClusterNodeRecord{ID: "c", RaftID: 2}, 0),
		"stale member":   {Op: OpRegisterNode, NodeID: "b", Payload: member},
		"upsert":         {Op: OpUpsertNode, NodeID: "b", Payload: payload},
	} {
		var ce *ConflictError
		if err := applyCmd(t, fsm, cmd); !errors.As(err, &ce) || ce.Check != CheckRaftIDInUse {
			t.Fatalf("%s: err = %v, want %s", name, err, CheckRaftIDInUse)
		}
	}

	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "b"}, 0)); err != nil {
		t.Fatal(err)
	}
	if b = mustNode(t, fsm, "b"); b.Removed || b.RaftID != 3 || b.Role != RoleVoter {
		t.Fatalf("re-added b = %+v, want live with raft id 3", b)
	}
	// The ID b had stays retired although no record holds it any more.
	var ce *ConflictError
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "c", RaftID: 2}, 0)); !errors.As(err, &ce) || ce.Check != CheckRaftIDInUse {
		t.Fatalf("retired id err = %v", err)
	}
	// A live record may name its own ID.
	if err := applyCmd(t, fsm, registerCmd(t, ClusterNodeRecord{ID: "a", RaftID: 1}, 0)); err != nil {
		t.Fatalf("own id: %v", err)
	}

	// Upsert brings a removed node back with a fresh ID too.
	if err := applyCmd(t, fsm, del); err != nil {
		t.Fatal(err)
	}
	payload, _ = json.Marshal(ClusterNodeRecord{ID: "b"})
	if err := applyCmd(t, fsm, CoordinationCommand{Op: OpUpsertNode, NodeID: "b", Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if b = mustNode(t, fsm, "b"); b.Removed || b.RaftID != 4 {
		t.Fatalf("upserted b = %+v, want live with raft id 4", b)
	}

	// Removal and the counter survive snapshots.
	if err := applyCmd(t, fsm, del); err != nil {
		t.Fatal(err)
	}
	data, err := fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	dst := newTestFSM(t)
	if err := dst.Restore(data); err != nil {
		t.Fatal(err)
	}
	if b = mustNode(t, dst, "b"); !b.Removed || b.RaftID != 4 {
		t.Fatalf("restored b = %+v", b)
	}
	if c, _ := dst.RaftIDCounter(); c != 4 {
		t.Fatalf("restored counter = %d, want 4", c)
	}
	if state, _ := dst.SnapshotState(); len(state.Nodes) != 1 {
		t.Fatalf("listed nodes = %+v, want only a", state.Nodes)
	}

	// Removing a member that has no record yet retires its ID.
	raw, _ := json.Marshal(deleteNodePayload{RaftID: 9})
	if err := applyCmd(t, dst, CoordinationCommand{Op: OpDeleteNode, NodeID: "old", Payload: raw}); err != nil {
		t.Fatal(err)
	}
	if c, _ := dst.RaftIDCounter(); c != 9 {
		t.Fatalf("counter = %d, want 9", c)
	}
}
