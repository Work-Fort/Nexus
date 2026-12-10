// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestPlanScheduling_UnifiedPoolNoOrdinaryPreemptAndBackfill(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Ordinary job must NOT preempt another ordinary job and cannot use BorrowedAwayGiB.
	nodes := []NodeCapacity{
		{
			Name:              "ws-desktop",
			CapacityGiB:       128,
			ReservedSystemGiB: 64, // 64 GiB base usable
			UsedOrdinaryGiB:   50,
			BorrowedAwayGiB:   32, // only for preemptible jobs
		},
	}
	dec := PlanScheduling(now, 10*time.Minute, nodes, ScheduleRequest{
		JobID:     "ordinary-big",
		MemoryGiB: 30,
	})
	if dec.Action != ActionWait {
		t.Fatalf("ordinary job using borrowed/ordinary capacity = %+v, want ActionWait", dec)
	}

	// Preemptible job CAN use BorrowedAwayGiB.
	preDec := PlanScheduling(now, 10*time.Minute, nodes, ScheduleRequest{
		JobID:       "preemptible-away",
		MemoryGiB:   30,
		Preemptible: true,
	})
	if preDec.Action != ActionSchedule || !slices.Equal(preDec.Nodes, []string{"ws-desktop"}) {
		t.Fatalf("preemptible away decision = %+v, want ActionSchedule", preDec)
	}

	// ReclaimBorrowed evicts only preemptible borrowed jobs.
	evict := ReclaimBorrowed(NodeCapacity{
		CapacityGiB:        128,
		ReservedSystemGiB:  64,
		UsedOrdinaryGiB:    50,
		UsedPreemptibleGiB: 30,
		RunningJobs: []RunningAssignment{
			{JobID: "ordinary-1", MemoryGiB: 50, Preemptible: false},
			{JobID: "preemptible-away", MemoryGiB: 30, Preemptible: true, UsesBorrowed: true},
		},
	})
	if !slices.Equal(evict, []string{"preemptible-away"}) {
		t.Fatalf("ReclaimBorrowed = %v, want [preemptible-away]", evict)
	}
}

func TestPlanScheduling_MultiNodeReserveAndPreemptibleBackfill(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 15, 0, 0, time.UTC)

	// Node 1 free, Node 2 busy with ordinary job -> 2-node job returns ActionReserve.
	nodes := []NodeCapacity{
		{Name: "ts-1", CapacityGiB: 128},
		{Name: "ts-2", CapacityGiB: 128, UsedOrdinaryGiB: 90, RunningJobs: []RunningAssignment{{JobID: "ord-a", MemoryGiB: 90}}},
	}
	resDec := PlanScheduling(now, 10*time.Minute, nodes, ScheduleRequest{
		JobID:       "tp2-bench",
		MemoryGiB:   64,
		NodeCount:   2,
		Exclusive:   true,
		SubmittedAt: now.Add(-25 * time.Minute),
	})
	if resDec.Action != ActionReserve || !reflect.DeepEqual(resDec.Nodes, []string{"ts-1", "ts-2"}) {
		t.Fatalf("multi-node reserve = %+v, want ActionReserve [ts-1 ts-2]", resDec)
	}
	if got := EffectivePriority(ScheduleRequest{Priority: 5, SubmittedAt: now.Add(-25 * time.Minute)}, now, 10*time.Minute); got <= 1005 {
		t.Errorf("aged priority = %d, want boost > 1005", got)
	}

	// Reserved node blocks ordinary job, but allows preemptible backfill.
	nodes[0].ReservedForJob = "tp2-bench"
	if ord := PlanScheduling(now, 10*time.Minute, nodes[:1], ScheduleRequest{JobID: "ord-late", MemoryGiB: 16}); ord.Action != ActionWait {
		t.Fatalf("reserved node must block ordinary job: %+v", ord)
	}
	if bf := PlanScheduling(now, 10*time.Minute, nodes[:1], ScheduleRequest{JobID: "bf-pre", MemoryGiB: 16, Preemptible: true}); bf.Action != ActionSchedule {
		t.Fatalf("reserved node must allow preemptible backfill: %+v", bf)
	}
}
