// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const gib = int64(1) << 30

func hwVMClaim(id string, gibs int64) rootdomain.HardwareClaim {
	return rootdomain.HardwareClaim{Owner: rootdomain.HardwareClaimVMPrefix + id, VM: id, Persistent: true,
		Classes: []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}, MemoryBytes: gibs * gib, ExclusiveKeys: []string{"char:226:128"}}
}

// A running hardware VM's bounded memory is not usable by jobs: a build that fits beside
// the baseline but not beside the VM waits, and starts once the VM stops. Its claim is
// reserved in the shared ledger while it runs and released when it ends.
func TestHardwareVMMemoryIsNotUsableByJobs(t *testing.T) {
	t.Parallel()
	be2 := newBuildEnv(t, 40) // 64 GiB, the baseline 16: a build of 40 fits alone
	l := rootdomain.NewHardwareClaimLedger(0)
	l.ReconcileVMs([]rootdomain.HardwareClaim{hwVMClaim("gpu-vm", 20)})
	be2.hw = l
	be2.build()
	q := be2.queue()
	if q.Memory == nil || q.Memory.UsableGiB != 44 || q.Memory.HardwareVMs != 1 || q.Memory.HardwareVMsGiB != 20 {
		t.Fatalf("memory claims with a hardware VM: %+v", q.Memory)
	}
	be2.submit(be2.buildDoc("b1", "main"))
	var sawWait bool
	be2.run(func() bool {
		if !sawWait && be2.pending("b1") && strings.HasPrefix(be2.holdOf("b1"), "waiting for memory") {
			sawWait = true
			l.Release(rootdomain.HardwareClaimVMPrefix + "gpu-vm") // the VM stops
		}
		return be2.done("b1")
	}, nil)
	if !sawWait {
		t.Fatal("the build did not wait for the hardware VM's memory")
	}
	for _, c := range l.Claims() {
		if c.Owner == rootdomain.HardwareClaimJobPrefix+"b1" {
			t.Fatalf("the finished build's claim is still reserved: %+v", l.Claims())
		}
	}
}

// Observational gossip carries a node's VM hardware claims to a peer leader, which sees
// them in its schedule preview: a machine-exclusive benchmark refuses that node.
func TestHardwareClaimsGossipToPeerLeader(t *testing.T) {
	member := consensus.NewObservationalStore()
	leader := consensus.NewObservationalStore()
	l := rootdomain.NewHardwareClaimLedger(0)
	l.ReconcileVMs([]rootdomain.HardwareClaim{hwVMClaim("gpu-vm", 20)})
	if err := service.PublishHardwareClaims(member, "member", l); err != nil {
		t.Fatal(err)
	}
	leader.Merge(member.Snapshot())
	got := service.GossipHardwareClaims(leader)
	if len(got["member"]) != 1 || got["member"][0].VM != "gpu-vm" || got["member"][0].MemoryMiB != 20*1024 {
		t.Fatalf("leader sees %+v", got)
	}
	raw, _ := json.Marshal(leader.Snapshot())
	if strings.Contains(string(raw), "char:226") {
		t.Fatalf("gossip leaks device numbers: %s", raw)
	}

	e := newEnv(t)
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}, MachineName: "leader"}, service.Deps{Store: e.store, Log: slog.New(slog.DiscardHandler), Gossip: leader})
	nodes := []domain.NodeCapacity{{Name: "member", CapacityGiB: 64}, {Name: "other", CapacityGiB: 64}}
	d := svc.SchedulePreview(domain.ScheduleRequest{JobID: "bench", MemoryGiB: 8, Exclusive: true}, nodes)
	if d.Action != domain.ActionSchedule || len(d.Nodes) != 1 || d.Nodes[0] != "other" {
		t.Fatalf("exclusive benchmark placement %+v, want the node without a hardware VM", d)
	}
	d = svc.SchedulePreview(domain.ScheduleRequest{JobID: "big", MemoryGiB: 50}, nodes[:1])
	if d.Action == domain.ActionSchedule {
		t.Fatalf("a 50 GiB job fit beside a 20 GiB hardware VM on 64 GiB: %+v", d)
	}
}

// GET /v1/node/status lists the hardware claims, without host paths or device numbers.
func TestNodeStatusHardwareClaims(t *testing.T) {
	e := newEnv(t)
	l := rootdomain.NewHardwareClaimLedger(0)
	l.ReconcileVMs([]rootdomain.HardwareClaim{hwVMClaim("gpu-vm", 2)})
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}, MachineName: "n1"}, service.Deps{Store: e.store, Log: slog.New(slog.DiscardHandler), HardwareClaims: l})
	st := svc.NodeStatus(t.Context())
	if len(st.HardwareClaims) != 1 || st.HardwareClaims[0].VM != "gpu-vm" || !st.HardwareClaims[0].Persistent || st.HardwareClaims[0].MemoryMiB != 2048 {
		t.Fatalf("hardware_claims %+v", st.HardwareClaims)
	}
	raw, _ := json.Marshal(st.HardwareClaims)
	if !strings.Contains(string(raw), `"classes":["gpu"]`) || strings.Contains(string(raw), "char:") || strings.Contains(string(raw), "/dev/") {
		t.Fatalf("hardware_claims wire form %s", raw)
	}
	raw, _ = json.Marshal(st)
	if !strings.Contains(string(raw), `"supports_vm_device_classes":true`) {
		t.Fatalf("a node with the VM service must report supports_vm_device_classes: %s", raw)
	}
	// Proto's NodeStatus (supports_vm_device_classes = 14) reads the same key.
	var wire nexusv1.NodeStatus
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &wire); err != nil || !wire.GetSupportsVmDeviceClasses() {
		t.Fatalf("Proto NodeStatus decode: %v, supports_vm_device_classes=%v", err, wire.GetSupportsVmDeviceClasses())
	}
	none, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{Store: e.store, Log: slog.New(slog.DiscardHandler)})
	raw, _ = json.Marshal(none.NodeStatus(t.Context()))
	if !strings.Contains(string(raw), `"hardware_claims":[]`) {
		t.Fatalf("no ledger: %s", raw)
	}
	if !strings.Contains(string(raw), `"supports_vm_device_classes":false`) {
		t.Fatalf("a node without the VM service must not report VM device classes: %s", raw)
	}
}

// A quiet (machine-exclusive) job does not start on a node a hardware VM runs on; it starts
// once the VM stops, and while it runs no hardware VM may start beside it.
func TestQuietJobWaitsForHardwareVM(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	l := rootdomain.NewHardwareClaimLedger(0)
	l.ReconcileVMs([]rootdomain.HardwareClaim{hwVMClaim("gpu-vm", 4)})
	be.hw = l
	be.build()
	quiet := strings.Replace(be.doc("q1", base, 0, "fake", "--spans", "1", "--sleep", "0.1"), `"owner"`, `"quiet":true,"owner"`, 1)
	be.submit(quiet)
	var sawWait, sawRefused bool
	be.run(func() bool {
		if !sawWait && be.pending("q1") && strings.HasPrefix(be.holdOf("q1"), "waiting for the machine: 1 hardware VM runs") {
			sawWait = true
			l.Release(rootdomain.HardwareClaimVMPrefix + "gpu-vm")
		}
		if j, err := be.store.GetJob(context.Background(), "q1"); !sawRefused && err == nil && j.State == domain.JobRunning {
			if err := l.Reserve(hwVMClaim("vm-2", 1)); errors.Is(err, rootdomain.ErrInsufficientCapacity) {
				sawRefused = true
			} else if err == nil {
				t.Errorf("a hardware VM started beside the running quiet job")
				l.Release(rootdomain.HardwareClaimVMPrefix + "vm-2")
			}
		}
		return be.done("q1")
	}, nil)
	if !sawWait {
		t.Fatal("the quiet job did not wait for the hardware VM")
	}
	if !sawRefused {
		t.Fatal("no VM start was tried (and refused) while the quiet job ran")
	}
	if err := l.Reserve(hwVMClaim("vm-2", 1)); err != nil {
		t.Fatalf("a VM start once the quiet job ended: %v", err)
	}
}
