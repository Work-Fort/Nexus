package service

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestAttachUnitPassesCloudUnits(t *testing.T) {
	for in, want := range map[string]string{
		"nexus-step-x.service": "nexus-step-x.service",
		"cloud:p/nexus-a-b#1":  "cloud:p/nexus-a-b#1",
		"nexus-step-x":         "",
	} {
		if got := attachUnit(in); got != want {
			t.Errorf("attachUnit(%q) = %q, want %q", in, got, want)
		}
	}
}

// A cloud job claims no local memory and holds no slot of the lane; its slot is numbered
// apart from the lane's.
func TestCloudRunHoldsNoSlotNorClaim(t *testing.T) {
	b := &backgroundLane{runs: map[string]*bgRun{}, changes: newChanges()}
	build := func(id string) *domain.Job {
		return &domain.Job{ID: id, Spec: domain.JobSpec{Build: &domain.BuildSpec{MemoryGiB: 8}}}
	}
	local := b.add(build("l1"), "")
	cloud := b.add(build("c1"), "pool")
	if local.slot != 1 || local.claim != 8 {
		t.Errorf("local run: slot %d claim %d", local.slot, local.claim)
	}
	if cloud.slot < cloudSlotBase || cloud.claim != 0 {
		t.Errorf("cloud run: slot %d claim %d", cloud.slot, cloud.claim)
	}
	if n := b.count(); n != 1 {
		t.Errorf("count = %d, want 1 (the cloud run holds no slot)", n)
	}
	if n := b.cloudCount("pool"); n != 1 {
		t.Errorf("cloudCount = %d, want 1", n)
	}
	if got := b.freeSlots(1); len(got) != 0 {
		t.Errorf("freeSlots(1) = %v, want none", got)
	}
}
