// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

// newLeaderSyncer returns a syncer on node "a", the leader of a cluster of one.
func newLeaderSyncer(t *testing.T) *raftClusterSyncer {
	t.Helper()
	net := consensus.NewInMemNetwork()
	n, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID: "a", Role: consensus.RoleVoter, Transport: net.TransportFor("a"), UseClusterFSM: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	net.Register(n)
	if won, err := n.StartElection(t.Context()); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	return newRaftClusterSyncer(n, nil)
}

// proposals returns how many Raft entries fn commits.
func proposals(t *testing.T, s *raftClusterSyncer, fn func() error) uint64 {
	t.Helper()
	_, _, _, before := s.rn.Status()
	if err := fn(); err != nil {
		t.Fatal(err)
	}
	_, _, _, after := s.rn.Status()
	return after - before
}

func proposeT(t *testing.T, s *raftClusterSyncer, op consensus.CoordinationOp, key string, payload any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	cmd := consensus.CoordinationCommand{Op: op, Key: key, Payload: raw}
	if err := s.proposeOrForward(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
}

func testVM() *domain.VM {
	return &domain.VM{ID: "vm-1", NodeID: "a", Name: "web", State: domain.VMStateRunning, Image: "img:1",
		Runtime: "runc", IP: "10.0.0.2", NetworkID: "net-1"}
}

func testDrive() *domain.Drive {
	return &domain.Drive{ID: "d-1", NodeID: "a", Name: "data", SizeBytes: 1 << 30, MountPath: "/data",
		Attachments: []domain.DriveAttachment{{VMID: "vm-1"}}}
}

func testNetwork() *domain.VirtualNetwork {
	return &domain.VirtualNetwork{ID: "net-1", NodeID: "a", Name: "vpc", CIDR: "10.9.0.0/24", Gateway: "10.9.0.1",
		BridgeName: "br1", Isolation: domain.NetworkIsolationVPC,
		FirewallRules: []domain.FirewallRule{{ID: "r1", Direction: "ingress", Action: "allow", Protocol: "tcp", Port: 443}}}
}

// checkSync reports a base record, then expects no proposal for the same record, from this
// syncer or from one with no memory of the first report (a restarted daemon), and one proposal
// for each changed record.
func checkSync[T any](t *testing.T, base func() *T, sync func(*raftClusterSyncer, context.Context, *T) error, changes map[string]func(*T)) {
	t.Helper()
	s := newLeaderSyncer(t)
	report := func(s *raftClusterSyncer, rec *T) uint64 {
		t.Helper()
		return proposals(t, s, func() error { return sync(s, t.Context(), rec) })
	}
	if got := report(s, base()); got != 1 {
		t.Fatalf("missing record: %d proposals, want 1", got)
	}
	if got := report(s, base()); got != 0 {
		t.Fatalf("unchanged record: %d proposals, want 0", got)
	}
	if got := report(newRaftClusterSyncer(s.rn, nil), base()); got != 0 {
		t.Fatalf("unchanged record after a restart: %d proposals, want 0", got)
	}
	for name, change := range changes {
		// A fresh syncer each time, so only the comparison with the replica decides.
		rec := base()
		change(rec)
		if got := report(newRaftClusterSyncer(s.rn, nil), rec); got != 1 {
			t.Errorf("%s changed: %d proposals, want 1", name, got)
		}
		if got := report(newRaftClusterSyncer(s.rn, nil), rec); got != 0 {
			t.Errorf("%s reported again: %d proposals, want 0", name, got)
		}
		if got := report(newRaftClusterSyncer(s.rn, nil), base()); got != 1 {
			t.Errorf("%s changed back: %d proposals, want 1", name, got)
		}
	}
}

func TestSyncVM_ProposesOnlyChanges(t *testing.T) {
	t.Parallel()
	checkSync(t, testVM, (*raftClusterSyncer).SyncVM, map[string]func(*domain.VM){
		"name":    func(v *domain.VM) { v.Name = "web2" },
		"state":   func(v *domain.VM) { v.State = domain.VMStateStopped },
		"image":   func(v *domain.VM) { v.Image = "img:2" },
		"runtime": func(v *domain.VM) { v.Runtime = "kata" },
		"ip":      func(v *domain.VM) { v.IP = "10.0.0.3" },
		"network": func(v *domain.VM) { v.NetworkID = "net-2" },
	})
}

func TestSyncDrive_ProposesOnlyChanges(t *testing.T) {
	t.Parallel()
	checkSync(t, testDrive, (*raftClusterSyncer).SyncDrive, map[string]func(*domain.Drive){
		"node":  func(d *domain.Drive) { d.NodeID = "b" },
		"name":  func(d *domain.Drive) { d.Name = "data2" },
		"size":  func(d *domain.Drive) { d.SizeBytes++ },
		"mount": func(d *domain.Drive) { d.MountPath = "/mnt" },
		"vm":    func(d *domain.Drive) { d.Attachments = nil },
	})
}

func TestSyncNetwork_ProposesOnlyChanges(t *testing.T) {
	t.Parallel()
	checkSync(t, testNetwork, (*raftClusterSyncer).SyncNetwork, map[string]func(*domain.VirtualNetwork){
		"node":       func(n *domain.VirtualNetwork) { n.NodeID = "b" },
		"name":       func(n *domain.VirtualNetwork) { n.Name = "vpc2" },
		"cidr":       func(n *domain.VirtualNetwork) { n.CIDR = "10.8.0.0/24" },
		"gateway":    func(n *domain.VirtualNetwork) { n.Gateway = "10.9.0.254" },
		"bridge":     func(n *domain.VirtualNetwork) { n.BridgeName = "br2" },
		"isolation":  func(n *domain.VirtualNetwork) { n.Isolation = "other" },
		"vpn expose": func(n *domain.VirtualNetwork) { n.VPNExpose = true },
		"rule port":  func(n *domain.VirtualNetwork) { n.FirewallRules[0].Port = 80 },
		"no rules":   func(n *domain.VirtualNetwork) { n.FirewallRules = nil },
	})
}

func TestSyncVM_OpenMoveStillProposes(t *testing.T) {
	t.Parallel()
	s := newLeaderSyncer(t)
	sync := func() error { return s.SyncVM(t.Context(), testVM()) }
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		proposeT(t, s, consensus.OpUpsertNode, id, consensus.ClusterNodeRecord{ID: id, Role: consensus.RoleVoter})
	}
	proposeT(t, s, consensus.OpBeginMove, "vm-1", consensus.OwnershipPayload{MoveID: "m-1", VMID: "vm-1", From: "a", To: "b", Epoch: 1})
	if rec, _, err := s.rn.ClusterFSM().VM("vm-1"); err != nil || rec.MoveID != "m-1" {
		t.Fatalf("vm = %+v, %v; want an open move", rec, err)
	}
	if got := proposals(t, s, sync); got != 1 {
		t.Fatalf("moving vm: %d proposals, want 1", got)
	}
}

// A record another node owns is still proposed, so the caller hears that the cluster refuses it.
func TestSyncVM_OtherOwnerStillProposes(t *testing.T) {
	t.Parallel()
	s := newLeaderSyncer(t)
	other := testVM()
	other.NodeID = "b"
	if err := s.SyncVM(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncVM(t.Context(), testVM()); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("err = %v, want a conflict", err)
	}
}

// The upsert reserves a VM's name once it is free, so a VM without its name keeps proposing.
func TestSyncVM_ReservesFreedName(t *testing.T) {
	t.Parallel()
	s := newLeaderSyncer(t)
	first, second := testVM(), testVM()
	second.ID = "vm-2"
	for _, vm := range []*domain.VM{first, second} {
		if err := s.SyncVM(t.Context(), vm); err != nil {
			t.Fatal(err)
		}
	}
	syncSecond := func() error { return s.SyncVM(t.Context(), second) }
	if got := proposals(t, s, syncSecond); got != 0 {
		t.Fatalf("name held by another vm: %d proposals, want 0", got)
	}
	if err := s.DeleteVM(t.Context(), first.ID); err != nil {
		t.Fatal(err)
	}
	if got := proposals(t, s, syncSecond); got != 1 {
		t.Fatalf("name free: %d proposals, want 1", got)
	}
	if id, ok, err := s.rn.ClusterFSM().VMName("web"); err != nil || !ok || id != "vm-2" {
		t.Fatalf("name held by %q, %v, %v; want vm-2", id, ok, err)
	}
}

func TestSync_DeletedRecordIsProposedAgain(t *testing.T) {
	t.Parallel()
	s := newLeaderSyncer(t)
	sync := func() error { return s.SyncDrive(t.Context(), testDrive()) }
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	if got := proposals(t, s, func() error { return s.DeleteDrive(t.Context(), "d-1") }); got != 1 {
		t.Fatalf("delete: %d proposals, want 1", got)
	}
	if got := proposals(t, s, sync); got != 1 {
		t.Fatalf("after delete: %d proposals, want 1", got)
	}
}

func TestSameFirewallRules(t *testing.T) {
	t.Parallel()
	const rule = `[{"direction":"ingress","action":"allow","protocol":"tcp","port":443}]`
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"", "null", true},
		{"[]", "null", true},
		{rule, `[ {"port": 443, "protocol":"tcp", "action":"allow", "direction":"ingress"} ]`, true},
		{rule, "[]", false},
		{"{", "{", false},
	} {
		if got := sameFirewallRules(json.RawMessage(tc.a), json.RawMessage(tc.b)); got != tc.want {
			t.Errorf("sameFirewallRules(%s, %s) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// A follower's replica can trail the leader. A change back to what the stale replica still
// shows must reach the leader, also when the outcome of the change before it is unknown.
func TestSync_StaleReplicaDoesNotHideAChange(t *testing.T) {
	t.Parallel()
	net := consensus.NewInMemNetwork()
	var lead *consensus.RaftNode
	var loseReply atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cmd consensus.CoordinationCommand
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := lead.ProposeChecked(r.Context(), cmd); err != nil || loseReply.Load() {
			http.Error(w, "no reply", http.StatusBadGateway)
		}
	}))
	t.Cleanup(srv.Close)
	peers := []consensus.PeerConfig{
		{ID: "lead", Role: consensus.RoleVoter, Addr: srv.URL},
		{ID: "a", Role: consensus.RoleNonVoter, Addr: "http://192.0.2.1:8377"},
	}
	mk := func(id string, role consensus.NodeRole) *consensus.RaftNode {
		n, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID: id, Role: role, Peers: peers, Transport: net.TransportFor(id), UseClusterFSM: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		net.Register(n)
		return n
	}
	lead = mk("lead", consensus.RoleVoter)
	follower := mk("a", consensus.RoleNonVoter)
	if won, err := lead.StartElection(t.Context()); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	s := newRaftClusterSyncer(follower, nil)
	running, stopped := testVM(), testVM()
	stopped.State = domain.VMStateStopped
	if err := s.SyncVM(t.Context(), running); err != nil {
		t.Fatal(err)
	}
	lead.Tick(t.Context())
	if rec, ok, err := follower.ClusterFSM().VM("vm-1"); err != nil || !ok || rec.State != string(running.State) {
		t.Fatalf("follower's vm = %+v, %v, %v", rec, ok, err)
	}
	wantLeader := func(st domain.VMState) {
		t.Helper()
		if rec, _, err := lead.ClusterFSM().VM("vm-1"); err != nil || rec.State != string(st) {
			t.Fatalf("leader's vm state = %q, %v; want %q", rec.State, err, st)
		}
	}

	net.Isolate("a") // the replica stays at "running" from here on
	for _, lost := range []bool{false, true} {
		loseReply.Store(lost)
		if err := s.SyncVM(t.Context(), stopped); (err != nil) != lost {
			t.Fatalf("lost reply %v: err = %v", lost, err)
		}
		loseReply.Store(false)
		wantLeader(stopped.State)
		if err := s.SyncVM(t.Context(), running); err != nil {
			t.Fatal(err)
		}
		wantLeader(running.State)
	}
}
