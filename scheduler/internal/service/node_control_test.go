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

func (h mockWorkloadHandle) ID() string                               { return h.id }
func (mockWorkloadHandle) Wait(context.Context) (rootdomain.ExitRecord, error) {
	return rootdomain.ExitRecord{ExitCode: 0}, nil
}
func (mockWorkloadHandle) Kill(context.Context, syscall.Signal) error      { return nil }
func (mockWorkloadHandle) Stop(context.Context, time.Duration) error        { return nil }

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

func TestNodeControl_TaintsCordonDrainAwayAndConsensus(t *testing.T) {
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

	awayCtrl := &interactive.AwayController{
		Config: rootdomain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   32,
			TotalCores:          32,
			DesktopReserveCores: 8,
			AwayReclaimGiB:      16,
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
		d.Away = awayCtrl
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

	// 3. GoAway / ComeBack updates status and gossip.
	awaySt, err := svc.GoAway(ctx)
	if err != nil {
		t.Fatalf("GoAway: %v", err)
	}
	if awaySt.Mode != rootdomain.ModeAway || awaySt.BorrowedPreemptibleGiB != 16 {
		t.Fatalf("GoAway status unexpected: %+v", awaySt)
	}
	backSt, err := svc.ComeBack(ctx)
	if err != nil {
		t.Fatalf("ComeBack: %v", err)
	}
	if backSt.Mode != rootdomain.ModePresent || backSt.BorrowedPreemptibleGiB != 0 {
		t.Fatalf("ComeBack status unexpected: %+v", backSt)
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
