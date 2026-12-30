// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"testing"
	"time"
)

func TestPlanSchedulingHardwareVMs(t *testing.T) {
	now := time.Unix(0, 0)
	nodes := []NodeCapacity{{Name: "vm-node", CapacityGiB: 64, HardwareVMs: 1, HardwareVMGiB: 20}, {Name: "free", CapacityGiB: 64}}
	if got := nodes[0].BaseUsableGiB(); got != 44 {
		t.Fatalf("usable beside a hardware VM: %d, want 44", got)
	}
	d := PlanScheduling(now, 0, nodes[:1], ScheduleRequest{JobID: "bench", MemoryGiB: 4, Exclusive: true})
	if d.Action != ActionWait {
		t.Fatalf("machine-exclusive benchmark on a node with a hardware VM: %+v", d)
	}
	d = PlanScheduling(now, 0, nodes, ScheduleRequest{JobID: "bench", MemoryGiB: 4, Exclusive: true})
	if d.Action != ActionSchedule || d.Nodes[0] != "free" {
		t.Fatalf("benchmark placement %+v", d)
	}
	d = PlanScheduling(now, 0, nodes[:1], ScheduleRequest{JobID: "j", MemoryGiB: 44})
	if d.Action != ActionSchedule {
		t.Fatalf("an ordinary job filling what the VM leaves: %+v", d)
	}
	d = PlanScheduling(now, 0, nodes[:1], ScheduleRequest{JobID: "j", MemoryGiB: 45})
	if d.Action == ActionSchedule {
		t.Fatalf("a job over what the VM leaves was placed: %+v", d)
	}
}
