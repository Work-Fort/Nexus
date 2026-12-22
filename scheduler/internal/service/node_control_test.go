// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/interactive"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func newTestServicePhase62(t *testing.T, extraDeps func(*Deps)) *Service {
	t.Helper()
	dir := t.TempDir()
	store, err := sqlite.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	fakeRoot := filepath.Join(dir, "fake")
	_ = os.MkdirAll(fakeRoot, 0o755)
	mach, err := machine.NewFake(fakeRoot)
	if err != nil {
		t.Fatalf("NewFake: %v", err)
	}

	pol := &domain.Policy{
		Cluster: &domain.ClusterSettings{AgedAfter: 0},
	}
	deps := Deps{
		Store:   store,
		Machine: mach,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if extraDeps != nil {
		extraDeps(&deps)
	}
	svc, _ := New(Config{
		MachineName: "node-a",
		Policy:      pol,
	}, deps)
	return svc
}

type mockWorkloadHandle struct {
	id string
}

func (h mockWorkloadHandle) ID() string { return h.id }
func (mockWorkloadHandle) Wait(context.Context) (rootdomain.ExitRecord, error) {
	return rootdomain.ExitRecord{ExitCode: 0}, nil
}
func (mockWorkloadHandle) Kill(context.Context, syscall.Signal) error { return nil }
func (mockWorkloadHandle) Stop(context.Context, time.Duration) error  { return nil }

type mockWorkloadRT struct {
	mu       sync.Mutex
	started  []string
	tornDown []string
}

func (*mockWorkloadRT) Kind() rootdomain.RuntimeKind { return rootdomain.RuntimePodman }
func (m *mockWorkloadRT) Run(_ context.Context, spec rootdomain.WorkloadSpec) (rootdomain.WorkloadHandle, error) {
	m.mu.Lock()
	m.started = append(m.started, spec.ID)
	m.mu.Unlock()
	return mockWorkloadHandle{id: spec.ID}, nil
}
func (*mockWorkloadRT) Status(context.Context, string) (rootdomain.WorkloadStatus, error) {
	return rootdomain.WorkloadStatus{}, nil
}
func (*mockWorkloadRT) Logs(context.Context, string, int, int64) ([]byte, error) { return nil, nil }
func (*mockWorkloadRT) Stop(context.Context, string, time.Duration) error        { return nil }
func (m *mockWorkloadRT) Teardown(_ context.Context, id string) error {
	m.mu.Lock()
	m.tornDown = append(m.tornDown, id)
	m.mu.Unlock()
	return nil
}
func (*mockWorkloadRT) List(context.Context, map[string]string) ([]rootdomain.WorkloadStatus, error) {
	return nil, nil
}

func TestNodeControl_TaintsCordonDrainLendAndConsensus(t *testing.T) {
	tmp := t.TempDir()
	net := consensus.NewInMemNetwork()
	fsm := consensus.NewCoordinationFSM()
	rn, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:        "node-a",
		Role:      consensus.RoleVoter,
		Peers:     []consensus.PeerConfig{{ID: "node-a", Role: consensus.RoleVoter}},
		StatePath: filepath.Join(tmp, "raft.json"),
		Transport: net.TransportFor("node-a"),
		FSM:       fsm,
	})
	if err != nil {
		t.Fatalf("NewRaftNode: %v", err)
	}
	net.Register(rn)

	ctx := context.Background()
	won, err := rn.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("StartElection: won=%v err=%v", won, err)
	}

	lendCtrl := &interactive.LendController{
		Config: rootdomain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   32,
			TotalCores:          32,
			DesktopReserveCores: 8,
			LendMemoryGiB:       16,
		},
		CgroupRoot:    filepath.Join(tmp, "cgroup"),
		DesktopCgroup: "user.slice",
		SlicePath:     filepath.Join(tmp, "nexus.slice"),
	}

	mockRT := &mockWorkloadRT{}
	router := rootdomain.NewRuntimeRouter(nil, mockRT)
	gangCoord := &RDMAGangCoordinator{
		Launcher: NewRouterGangRankLauncher(router, nil),
		TokenGen: func() (string, error) { return "fixed-tok", nil },
	}

	svc := newTestServicePhase62(t, func(d *Deps) {
		d.Raft = rn
		d.Lend = lendCtrl
		d.Router = router
		d.RDMAGang = gangCoord
	})

	// 1. Validation & SetNodeTaints -> replicated into Raft FSM.
	if err := svc.SetNodeTaints(ctx, []domain.Taint{{Key: "gpu", Value: "a100", Effect: "BadEffect"}}); err == nil {
		t.Fatal("expected invalid taint effect error")
	}
	if err := svc.SetNodeTaints(ctx, []domain.Taint{{Key: "maint", Effect: domain.EffectNoExecute}}); err != nil {
		t.Fatalf("SetNodeTaints: %v", err)
	}
	if !slices.Equal(fsm.NodeTaints("node-a"), []string{"maint:NoExecute"}) {
		t.Fatalf("FSM taints = %v, want [maint:NoExecute]", fsm.NodeTaints("node-a"))
	}

	// 2. DrainNode cordons and classifies jobs.
	plan, err := svc.DrainNode(ctx, "", []domain.DrainCandidate{
		{JobID: "j-preempt", Preemptible: true},
		{JobID: "j-untolerated", Preemptible: false},
		{JobID: "j-tolerated", Preemptible: false, Tolerations: []domain.Toleration{{Key: "maint", Effect: domain.EffectNoExecute}}},
	})
	if err != nil {
		t.Fatalf("DrainNode: %v", err)
	}
	if !plan.Cordoned || len(plan.EvictImmediate) != 2 || !slices.Equal(plan.WaitGraceful, []string{"j-tolerated"}) {
		t.Fatalf("unexpected DrainPlan: %+v", plan)
	}

	// 3. LendMemory / ReclaimMemory updates status and gossip.
	lendSt, err := svc.LendMemory(ctx)
	if err != nil {
		t.Fatalf("LendMemory: %v", err)
	}
	if lendSt.Mode != rootdomain.ModeLending || lendSt.BorrowedPreemptibleGiB != 16 {
		t.Fatalf("LendMemory status unexpected: %+v", lendSt)
	}
	reclaimSt, err := svc.ReclaimMemory(ctx)
	if err != nil {
		t.Fatalf("ReclaimMemory: %v", err)
	}
	if reclaimSt.Mode != rootdomain.ModeReserved || reclaimSt.BorrowedPreemptibleGiB != 0 {
		t.Fatalf("ReclaimMemory status unexpected: %+v", reclaimSt)
	}

	// 4. PlanBuildGroup + GetBuildGroup.
	_, sum, err := svc.PlanBuildGroup(domain.JobGroupSpec{
		GroupID:        "grp-1",
		Owner:          "ci",
		RepoURL:        "https://example.com/repo.git",
		Commit:         "abcdef",
		ToolchainImage: "localhost/tc:latest",
		Tasks: []domain.MiseTaskNode{
			{Name: "test", Nexus: domain.MiseTaskNexusConfig{Shards: 2}},
		},
	})
	if err != nil {
		t.Fatalf("PlanBuildGroup: %v", err)
	}
	if sum.Total != 2 || sum.Pending != 2 {
		t.Fatalf("unexpected GroupSummary: %+v", sum)
	}
	if gotSum, ok := svc.GetBuildGroup("grp-1"); !ok || gotSum.Total != 2 {
		t.Fatalf("GetBuildGroup: ok=%v sum=%+v", ok, gotSum)
	}

	// 5. RDMA gang start + shutdown teardown via RouterGangRankLauncher.
	inv := map[string]rootdomain.HostInventory{
		"node-a": {
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
				rootdomain.DeviceClassRDMA: {
					{Path: "/dev/infiniband/uverbs0", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "mlx5_0", NodeGUID: "0001"},
				},
			},
		},
		"node-b": {
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
				rootdomain.DeviceClassRDMA: {
					{Path: "/dev/infiniband/uverbs0", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "mlx5_0", NodeGUID: "0002"},
				},
			},
		},
	}
	gangSpec := domain.RDMAGangSpec{
		ID:        "gang-1",
		Image:     "localhost/rpc:latest",
		WorldSize: 2,
		ModelPath: "qwen/model.gguf",
		ServePort: 8080,
		Ranks: []domain.RDMARankAssignment{
			{Rank: 0, Machine: "node-a", RDMANodeGUID: "0001", LinkAddress: "10.0.0.1", MemoryClaimGiB: 16},
			{Rank: 1, Machine: "node-b", RDMANodeGUID: "0002", LinkAddress: "10.0.0.2", MemoryClaimGiB: 16},
		},
	}
	active, err := svc.StartRDMAGang(ctx, gangSpec, inv)
	if err != nil {
		t.Fatalf("StartRDMAGang: %v", err)
	}
	if active.ServeURL != "http://10.0.0.1:8080" || len(mockRT.started) != 2 {
		t.Fatalf("StartRDMAGang unexpected: %+v started=%v", active, mockRT.started)
	}
	svc.ShutdownGangs(ctx)
	if len(mockRT.tornDown) != 2 {
		t.Fatalf("expected 2 torn down ranks on ShutdownGangs, got %v", mockRT.tornDown)
	}

	// 6. NodeStatus + SchedulePreview reflect cordoned/tainted local state.
	st := svc.NodeStatus(ctx)
	if !st.Schedule.Cordoned || !st.Consensus.Enabled || !st.Consensus.Leader {
		t.Fatalf("NodeStatus unexpected: %+v", st)
	}
	dec := svc.SchedulePreview(domain.ScheduleRequest{JobID: "j1", MemoryGiB: 8}, []domain.NodeCapacity{
		{Name: "node-a", CapacityGiB: 64},
	})
	if dec.Action != domain.ActionWait {
		t.Fatalf("expected cordoned node-a to yield ActionWait, got %+v", dec)
	}
}

type spyEvictor struct {
	mu       sync.Mutex
	requests []rootdomain.EvictionRequest
	result   []rootdomain.MigratedWorkload
}

func (s *spyEvictor) EvictWorkloads(_ context.Context, req rootdomain.EvictionRequest) ([]rootdomain.MigratedWorkload, error) {
	s.mu.Lock()
	s.requests = append(s.requests, req)
	res := append([]rootdomain.MigratedWorkload(nil), s.result...)
	s.mu.Unlock()
	return res, nil
}

type fakePeerStatusReader struct {
	states map[string]domain.NodeScheduleState
}

func (f fakePeerStatusReader) NodeSchedule(_ context.Context, peer string) (domain.NodeScheduleState, error) {
	if st, ok := f.states[peer]; ok {
		return st, nil
	}
	return domain.NodeScheduleState{Name: peer}, nil
}

func TestNodeControl_NoExecuteEvictionEvacuateLinkModeAndHold(t *testing.T) {
	ctx := context.Background()
	evictor := &spyEvictor{
		result: []rootdomain.MigratedWorkload{{
			ID:         "vm-1",
			Name:       "bg-worker",
			FromNode:   "node-a",
			ToNode:     "node-b",
			WasRunning: true,
		}},
	}
	pool := transport.NewEndpointPool(map[string][]string{
		"node-b": {"http://192.0.2.2:8377", "http://100.64.0.2:8377"},
	})
	linkMon := transport.NewLinkMonitor(pool, transport.LinkMonitorConfig{
		Interface: "usb0",
		CheckFunc: func(string) (bool, error) { return true, nil },
	})
	linkMon.Step(ctx)

	svc := newTestServicePhase62(t, func(d *Deps) {
		d.Evictor = evictor
		d.PeerPool = pool
		d.LinkMonitor = linkMon
		d.PeerURLs = map[string]string{"node-b": "http://192.0.2.2:8377"}
		d.PeerStatusReader = fakePeerStatusReader{
			states: map[string]domain.NodeScheduleState{
				"node-b": {Name: "node-b", Ephemeral: true},
			},
		}
	})

	// 1. Applying a NoExecute taint invokes Evictor with live peer metadata and records eviction history.
	if err := svc.SetNodeTaints(ctx, []domain.Taint{{Key: "workload", Value: "inference", Effect: domain.EffectNoExecute}}); err != nil {
		t.Fatalf("SetNodeTaints NoExecute: %v", err)
	}
	if len(evictor.requests) != 1 || len(evictor.requests[0].Candidates) != 1 || !evictor.requests[0].Candidates[0].Ephemeral {
		t.Fatalf("unexpected evictor call on NoExecute taint: %+v", evictor.requests)
	}
	st := svc.NodeStatus(ctx)
	if len(st.RecentEvictions) != 1 || st.RecentEvictions[0].Name != "bg-worker" {
		t.Fatalf("expected RecentEvictions recorded in NodeStatus, got %+v", st.RecentEvictions)
	}

	// 2. Manual link mode toggles EndpointPool fallback routing cleanly.
	linkSt, err := svc.SetLinkMode("fallback")
	if err != nil || !linkSt.ForcedFallback || linkSt.Mode != "fallback" {
		t.Fatalf("SetLinkMode fallback = %+v, %v", linkSt, err)
	}
	st = svc.NodeStatus(ctx)
	if st.Link == nil || st.Link.Mode != "fallback" {
		t.Fatalf("expected fallback in NodeStatus.Link, got %+v", st.Link)
	}
	if _, err := svc.SetLinkMode("auto"); err != nil {
		t.Fatalf("SetLinkMode auto: %v", err)
	}

	// 3. EvacuateNode cordons and passes PreferPermanent when requested.
	res, err := svc.EvacuateNode(ctx, EvacuateRequest{PreferPermanent: true, Reason: "manual evacuate"})
	if err != nil {
		t.Fatalf("EvacuateNode: %v", err)
	}
	if !res.Cordoned || len(res.MigratedVMs) != 1 {
		t.Fatalf("unexpected EvacuateNode result: %+v", res)
	}
	if len(evictor.requests) != 2 || !evictor.requests[1].PreferPermanent {
		t.Fatalf("expected PreferPermanent passed on EvacuateNode, got %+v", evictor.requests)
	}

	// 4. HandleUndock cordons + evacuates, and HandleRedock uncordons auto-cordoned node.
	if err := svc.SetNodeCordon(ctx, false); err != nil {
		t.Fatal(err)
	}
	svc.HandleUndock(ctx)
	if !svc.NodeStatus(ctx).Schedule.Cordoned {
		t.Fatal("expected HandleUndock to cordon node")
	}
	svc.HandleRedock(ctx, true)
	if svc.NodeStatus(ctx).Schedule.Cordoned {
		t.Fatal("expected HandleRedock(true) to uncordon auto-cordoned node")
	}

	// 5. Cluster hold with EvictContainers triggers evictor once per hold.
	hold := &domain.Job{
		ID: "hold-1",
		Spec: domain.JobSpec{
			Lease: &domain.LeaseSpec{Holder: "head/j1", Hold: true, EvictContainers: true},
		},
	}
	beforeCalls := len(evictor.requests)
	svc.preemptFor(ctx, hold)
	svc.preemptFor(ctx, hold) // second call must be deduplicated
	if len(evictor.requests) != beforeCalls+1 {
		t.Fatalf("expected exactly 1 hold eviction call, got %d", len(evictor.requests)-beforeCalls)
	}

	// 6. Placement respects taints & ephemeral flag while admitting matching tolerations.
	ephemView := &domain.ClaimsView{
		Machine:  "node-ephem",
		Schedule: &domain.NodeScheduleState{Name: "node-ephem", Ephemeral: true},
		Pending:  map[string]int{domain.LaneMain: 0},
		Job:      &domain.JobClaim{Lane: domain.LaneMain},
	}
	permView := &domain.ClaimsView{
		Machine:  "node-perm",
		Schedule: &domain.NodeScheduleState{Name: "node-perm", Ephemeral: false},
		Pending:  map[string]int{domain.LaneMain: 0},
		Job:      &domain.JobClaim{Lane: domain.LaneMain},
	}
	ranked, _ := domain.RankPlacement([]domain.PlaceCandidate{
		{Name: "node-ephem", View: ephemView},
		{Name: "node-perm", View: permView},
	}, domain.PlaceNow)
	if !ranked[0].FitsNow || ranked[0].Index != 1 || ranked[1].FitsNow {
		t.Fatalf("expected untolerated ephemeral node rejected and permanent node picked: %+v", ranked)
	}
}
