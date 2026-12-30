// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// newScheduleService builds a Service named node over the SQLite store at dbPath.
func newScheduleService(t *testing.T, dbPath, node string, extra func(*Deps)) *Service {
	t.Helper()
	store, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	fakeRoot := filepath.Join(filepath.Dir(dbPath), "fake-"+node)
	_ = os.MkdirAll(fakeRoot, 0o755)
	mach, err := machine.NewFake(fakeRoot)
	if err != nil {
		t.Fatalf("NewFake: %v", err)
	}
	deps := Deps{Store: store, Machine: mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if extra != nil {
		extra(&deps)
	}
	svc, _ := New(Config{MachineName: node, Policy: &domain.Policy{Cluster: &domain.ClusterSettings{}}}, deps)
	return svc
}

func hasTaint(ts []domain.Taint, key string) bool {
	for _, t := range ts {
		if t.Key == key {
			return true
		}
	}
	return false
}

// Standalone (no consensus): cordon and explicitly set taints survive a Service restart over
// the same store.
func TestNodeSchedule_StandalonePersistsAcrossRestart(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "s.db")
	svc := newScheduleService(t, db, "node-a", nil)
	if err := svc.SetNodeCordon(ctx, true); err != nil {
		t.Fatalf("SetNodeCordon: %v", err)
	}
	if err := svc.SetNodeTaints(ctx, []domain.Taint{{Key: "maint", Effect: domain.EffectNoSchedule}}); err != nil {
		t.Fatalf("SetNodeTaints: %v", err)
	}
	again := newScheduleService(t, db, "node-a", nil)
	st := again.NodeStatus(ctx).Schedule
	if !st.Cordoned || !hasTaint(st.Taints, "maint") {
		t.Fatalf("after restart schedule = %+v", st)
	}
	if err := again.SetNodeCordon(ctx, false); err != nil {
		t.Fatalf("uncordon: %v", err)
	}
	third := newScheduleService(t, db, "node-a", nil)
	if st := third.NodeStatus(ctx).Schedule; st.Cordoned || !hasTaint(st.Taints, "maint") {
		t.Fatalf("after uncordon restart schedule = %+v", st)
	}
}

// Configured initial taints (and the cloud-broker taint) survive a fresh boot, a cordon, and
// a restart when taints were never set explicitly.
func TestNodeSchedule_InitialTaintsKeptOnBoot(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "s.db")
	initial := func(d *Deps) {
		d.InitialTaints = domain.WithCloudBrokerTaint([]domain.Taint{{Key: "cfg", Effect: domain.EffectPreferNoSchedule}}, true)
	}
	svc := newScheduleService(t, db, "node-a", initial)
	st := svc.NodeStatus(ctx).Schedule
	if !hasTaint(st.Taints, "cfg") || !domain.HasCloudBrokerTaint(st.Taints) {
		t.Fatalf("fresh boot taints = %+v", st.Taints)
	}
	if err := svc.SetNodeCordon(ctx, true); err != nil {
		t.Fatal(err)
	}
	again := newScheduleService(t, db, "node-a", initial)
	st = again.NodeStatus(ctx).Schedule
	if !st.Cordoned || !hasTaint(st.Taints, "cfg") || !domain.HasCloudBrokerTaint(st.Taints) {
		t.Fatalf("restart schedule = %+v", st)
	}
	// explicit taints replace the configured ones, but cloud-broker stays
	if err := again.SetNodeTaints(ctx, nil); err != nil {
		t.Fatal(err)
	}
	third := newScheduleService(t, db, "node-a", initial)
	st = third.NodeStatus(ctx).Schedule
	if hasTaint(st.Taints, "cfg") || !domain.HasCloudBrokerTaint(st.Taints) {
		t.Fatalf("explicit taints restart = %+v", st.Taints)
	}
}

func scheduleSyncServer(leader *atomic.Pointer[consensus.RaftNode]) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cmd consensus.CoordinationCommand
		if r.URL.Path != consensus.SyncPath || json.NewDecoder(r.Body).Decode(&cmd) != nil {
			http.NotFound(w, r)
			return
		}
		if err := consensus.ValidateSyncCommand(cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := leader.Load().ProposeChecked(r.Context(), cmd); err != nil {
			var ce *consensus.ConflictError
			if errors.As(err, &ce) {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(ce)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
}

// A follower's cordon is forwarded to the leader, persists in Raft, and a Service rebuilt over
// the same Raft node still reports it until it is uncordoned.
func TestNodeSchedule_FollowerForwardsAndPersists(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var leader atomic.Pointer[consensus.RaftNode]
	srv := scheduleSyncServer(&leader)
	defer srv.Close()
	tmp := t.TempDir()
	net := consensus.NewInMemNetwork()
	peers := []consensus.PeerConfig{{ID: "node-l", Role: consensus.RoleVoter, Addr: srv.URL}, {ID: "node-a", Role: consensus.RoleVoter}}
	mk := func(id string) *consensus.RaftNode {
		n, err := consensus.NewRaftNode(consensus.RaftConfig{ID: id, Role: consensus.RoleVoter, Peers: peers,
			DBPath: filepath.Join(tmp, id+".db"), Transport: net.TransportFor(id), UseClusterFSM: true})
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = n.Close() })
		net.Register(n)
		return n
	}
	ln, fn := mk("node-l"), mk("node-a")
	leader.Store(ln)
	if won, err := ln.StartElection(ctx); err != nil || !won {
		t.Fatalf("election = (%v, %v)", won, err)
	}
	for {
		if _, addr, _ := fn.LeaderAddr(); addr != "" {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("follower never learned the leader")
		}
		time.Sleep(10 * time.Millisecond)
	}
	db := filepath.Join(tmp, "svc.db")
	withRaft := func(d *Deps) { d.Raft = fn }
	svc := newScheduleService(t, db, "node-a", withRaft)
	if err := svc.SetNodeCordon(ctx, true); err != nil {
		t.Fatalf("SetNodeCordon on follower: %v", err)
	}
	if c, _, ok := ln.NodeSchedule("node-a"); !ok || !c {
		t.Fatalf("leader schedule for node-a = (%v, %v)", c, ok)
	}
	for {
		if c, _, ok := fn.NodeSchedule("node-a"); ok && c {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("follower never applied the cordon")
		}
		time.Sleep(10 * time.Millisecond)
	}
	again := newScheduleService(t, db, "node-a", withRaft)
	if !again.NodeStatus(ctx).Schedule.Cordoned {
		t.Fatal("cordon lost after Service restart")
	}
	if err := again.SetNodeCordon(ctx, false); err != nil {
		t.Fatalf("uncordon: %v", err)
	}
	if again.NodeStatus(ctx).Schedule.Cordoned {
		t.Fatal("still cordoned after uncordon")
	}
}

// With consensus on but no leader, SetNodeCordon fails and leaves the in-memory flag alone.
func TestNodeSchedule_NoLeaderFailsWithoutMutating(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tmp := t.TempDir()
	net := consensus.NewInMemNetwork()
	peers := []consensus.PeerConfig{{ID: "node-a", Role: consensus.RoleVoter}, {ID: "node-b", Role: consensus.RoleVoter}}
	n, err := consensus.NewRaftNode(consensus.RaftConfig{ID: "node-a", Role: consensus.RoleVoter, Peers: peers,
		DBPath: filepath.Join(tmp, "a.db"), Transport: net.TransportFor("node-a"), UseClusterFSM: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	net.Register(n)
	svc := newScheduleService(t, filepath.Join(tmp, "svc.db"), "node-a", func(d *Deps) { d.Raft = n })
	if err := svc.SetNodeCordon(ctx, true); err == nil {
		t.Fatal("SetNodeCordon succeeded without a leader")
	}
	if svc.NodeStatus(ctx).Schedule.Cordoned {
		t.Fatal("cordoned in memory although replication failed")
	}
	if err := svc.SetNodeTaints(ctx, []domain.Taint{{Key: "x", Effect: domain.EffectNoSchedule}}); err == nil {
		t.Fatal("SetNodeTaints succeeded without a leader")
	}
	if hasTaint(svc.NodeStatus(ctx).Schedule.Taints, "x") {
		t.Fatal("taint set in memory although replication failed")
	}
}
