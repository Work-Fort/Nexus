// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type fakeGangHandle struct {
	rank   int
	id     string
	exitCh chan rootdomain.ExitRecord
}

func (h *fakeGangHandle) Rank() int  { return h.rank }
func (h *fakeGangHandle) ID() string { return h.id }
func (h *fakeGangHandle) Wait(ctx context.Context) (rootdomain.ExitRecord, error) {
	select {
	case rec := <-h.exitCh:
		return rec, nil
	case <-ctx.Done():
		return rootdomain.ExitRecord{}, ctx.Err()
	}
}

type startedRankRecord struct {
	machine string
	spec    rootdomain.WorkloadSpec
	handle  *fakeGangHandle
}

type fakeGangLauncher struct {
	mu           sync.Mutex
	memAvail     map[string]int
	failStartOn  map[string]error
	starts       []startedRankRecord
	teardowns    []string
	active       map[string]*fakeGangHandle
	startNotify  chan startedRankRecord
}

func newFakeGangLauncher() *fakeGangLauncher {
	return &fakeGangLauncher{
		memAvail:    map[string]int{"head": 96, "member": 96},
		failStartOn: map[string]error{},
		active:      map[string]*fakeGangHandle{},
		startNotify: make(chan startedRankRecord, 16),
	}
}

func (f *fakeGangLauncher) CheckMemory(_ context.Context, machine string, claimGiB int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	avail := f.memAvail[machine]
	if claimGiB > avail {
		return fmt.Errorf("claimed %d GiB > available %d GiB", claimGiB, avail)
	}
	return nil
}

func (f *fakeGangLauncher) StartRank(_ context.Context, machine string, spec rootdomain.WorkloadSpec) (service.GangRankHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failStartOn[machine]; err != nil {
		return nil, err
	}
	rank := 0
	if strings.HasSuffix(spec.ID, "-r1") {
		rank = 1
	}
	h := &fakeGangHandle{
		rank:   rank,
		id:     spec.ID,
		exitCh: make(chan rootdomain.ExitRecord, 1),
	}
	f.active[spec.ID] = h
	rec := startedRankRecord{machine: machine, spec: spec, handle: h}
	f.starts = append(f.starts, rec)
	select {
	case f.startNotify <- rec:
	default:
	}
	return h, nil
}

func (f *fakeGangLauncher) TeardownRank(_ context.Context, _ string, workloadID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.teardowns = append(f.teardowns, workloadID)
	delete(f.active, workloadID)
	return nil
}

func testGangInputs() (domain.RDMAGangSpec, map[string]rootdomain.HostInventory) {
	invs := map[string]rootdomain.HostInventory{
		"head": {
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
				rootdomain.DeviceClassRDMA: {
					{Path: "/dev/infiniband/uverbs0", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma0", NodeGUID: "aa:bb"},
				},
			},
		},
		"member": {
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
				rootdomain.DeviceClassRDMA: {
					{Path: "/dev/infiniband/uverbs1", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma1", PCIAddr: "0000:c6:00.6"},
				},
			},
		},
	}
	spec := domain.RDMAGangSpec{
		ID:        "tp2-job",
		Image:     "ghcr.io/example/gufo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		WorldSize: 2,
		ModelPath: "qwen/model.gguf",
		Ranks: []domain.RDMARankAssignment{
			{Rank: 0, Machine: "head", MemoryClaimGiB: 48, LinkAddress: "10.0.1.1", RDMANodeGUID: "aa:bb"},
			{Rank: 1, Machine: "member", MemoryClaimGiB: 48, LinkAddress: "10.0.1.2", RDMAPCIAddr: "0000:c6:00.6"},
		},
	}
	return spec, invs
}

func TestRDMAGang_MemoryGateAndRollbackOnPartialStartFailure(t *testing.T) {
	t.Parallel()
	spec, invs := testGangInputs()
	launcher := newFakeGangLauncher()
	launcher.memAvail["member"] = 16
	coord := &service.RDMAGangCoordinator{Launcher: launcher}

	if _, err := coord.StartGang(context.Background(), spec, invs); err == nil || !strings.Contains(err.Error(), "memory claim rejected") {
		t.Fatalf("expected memory claim failure, got %v", err)
	}
	if len(launcher.starts) != 0 {
		t.Fatalf("no rank may start when memory claim fails, got %d starts", len(launcher.starts))
	}

	// Fix memory and inject launch failure on member (rank 1) -> rank 0 must roll back.
	launcher.memAvail["member"] = 96
	launcher.failStartOn["member"] = errors.New("podman start timeout")
	if _, err := coord.StartGang(context.Background(), spec, invs); err == nil || !strings.Contains(err.Error(), "podman start timeout") {
		t.Fatalf("expected rank 1 start failure, got %v", err)
	}
	if len(launcher.active) != 0 || !slices.Contains(launcher.teardowns, "tp2-job-r0") {
		t.Fatalf("expected rank 0 rollback teardown, active=%v teardowns=%v", launcher.active, launcher.teardowns)
	}
}

func TestRDMAGang_CoordinatedRestartOnRank1AndRank0Failure(t *testing.T) {
	t.Parallel()
	spec, invs := testGangInputs()
	launcher := newFakeGangLauncher()
	tokenSeq := 0
	coord := &service.RDMAGangCoordinator{
		Launcher: launcher,
		TokenGen: func() (string, error) {
			tokenSeq++
			return fmt.Sprintf("tok-%d", tokenSeq), nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	doneErr := make(chan error, 1)
	go func() {
		doneErr <- coord.SuperviseGang(ctx, spec, invs, 2)
	}()

	awaitPair := func() (startedRankRecord, startedRankRecord) {
		t.Helper()
		a := <-launcher.startNotify
		b := <-launcher.startNotify
		if a.spec.ID > b.spec.ID {
			a, b = b, a
		}
		return a, b
	}

	// Gen 1: both ranks start with tok-1, rank 0 serves only. Crash rank 1 -> both tear down & restart.
	g1r0, g1r1 := awaitPair()
	if !slices.Contains(g1r0.spec.Command, "tok-1") || !slices.Contains(g1r1.spec.Command, "tok-1") {
		t.Fatalf("expected tok-1 in gen 1 commands: r0=%v r1=%v", g1r0.spec.Command, g1r1.spec.Command)
	}
	g1r1.handle.exitCh <- rootdomain.ExitRecord{ExitCode: 137, Error: "rdma peer lost"}

	// Gen 2: both ranks restart together with rotated tok-2. Crash rank 0 -> both restart.
	g2r0, g2r1 := awaitPair()
	if !slices.Contains(g2r0.spec.Command, "tok-2") || !slices.Contains(g2r1.spec.Command, "tok-2") {
		t.Fatalf("expected rotated tok-2 in gen 2 commands: r0=%v r1=%v", g2r0.spec.Command, g2r1.spec.Command)
	}
	g2r0.handle.exitCh <- rootdomain.ExitRecord{ExitCode: 1, Error: "gpu hang"}

	// Gen 3 (maxRestarts == 2 reached): crash rank 1 -> exhausts retries and leaves 0 active ranks.
	_, g3r1 := awaitPair()
	g3r1.handle.exitCh <- rootdomain.ExitRecord{ExitCode: 1}

	err := <-doneErr
	if err == nil || !strings.Contains(err.Error(), "failed after 2 restart(s)") {
		t.Fatalf("expected exhausted restart error, got %v", err)
	}

	launcher.mu.Lock()
	activeCount := len(launcher.active)
	totalStarts := len(launcher.starts)
	totalTeardowns := len(launcher.teardowns)
	launcher.mu.Unlock()
	if activeCount != 0 || totalStarts != 6 || totalTeardowns != 6 {
		t.Errorf("active=%d starts=%d teardowns=%d, want 0 / 6 / 6", activeCount, totalStarts, totalTeardowns)
	}
}
