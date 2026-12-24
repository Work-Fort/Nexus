// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestWithNoLocalWorkloadsTaint(t *testing.T) {
	base := []Taint{TaintCloudBroker}
	if got := WithNoLocalWorkloadsTaint(base, false); len(got) != 1 {
		t.Fatalf("local workloads allowed: %v", got)
	}
	got := WithNoLocalWorkloadsTaint(base, true)
	if len(got) != 2 || got[1] != TaintNoLocalWorkloads || len(base) != 1 {
		t.Fatalf("no local workloads: %v (base %v)", got, base)
	}
	if again := WithNoLocalWorkloadsTaint(got, true); len(again) != 2 {
		t.Fatalf("taint added twice: %v", again)
	}
}

func TestPlanSchedulingSkipsNoLocalWorkloadsNode(t *testing.T) {
	now := time.Now()
	allTols := []Toleration{{Operator: TolerationExists}}
	nodes := []NodeCapacity{
		{Name: "broker", CapacityGiB: 64, Schedule: NodeScheduleState{Taints: []Taint{TaintCloudBroker, TaintNoLocalWorkloads}}},
	}
	// Local job: never placed there, even tolerating everything.
	if dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "j", MemoryGiB: 8, Tolerations: allTols}); dec.Action == ActionSchedule {
		t.Fatalf("local job placed on broker-only node: %+v", dec)
	}
	// Cloud job: admitted.
	if dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "c", MemoryGiB: 8, Cloud: true}); dec.Action != ActionSchedule {
		t.Fatalf("cloud job on broker-only node: %+v", dec)
	}
	nodes = append(nodes, NodeCapacity{Name: "plain", CapacityGiB: 64})
	dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "j", MemoryGiB: 8})
	if dec.Action != ActionSchedule || !slices.Equal(dec.Nodes, []string{"plain"}) {
		t.Fatalf("local job: %+v, want plain", dec)
	}
}

func TestRankPlacementSkipsNoLocalWorkloadsNode(t *testing.T) {
	broker := &NodeScheduleState{Taints: []Taint{TaintNoLocalWorkloads}}
	view := func(cloud bool) *ClaimsView {
		return &ClaimsView{Machine: "broker", Schedule: broker, Job: &JobClaim{Lane: LaneBackground, Cloud: cloud, Tolerations: []Toleration{{Operator: TolerationExists}}}}
	}
	ranked, _ := RankPlacement([]PlaceCandidate{{Name: "broker", View: view(false)}}, PlaceNow)
	if len(ranked) != 1 || ranked[0].FitsNow || !strings.Contains(ranked[0].Reason, TaintNoLocalWorkloads.Key) {
		t.Fatalf("local job on broker-only node: %+v", ranked)
	}
	ranked, _ = RankPlacement([]PlaceCandidate{{Name: "broker", View: view(true)}}, PlaceNow)
	if len(ranked) != 1 || !ranked[0].FitsNow {
		t.Fatalf("cloud job on broker-only node: %+v", ranked)
	}
}

func TestRDMAGangRefusesNoLocalWorkloadsNode(t *testing.T) {
	g := RDMAGangSpec{ID: "g", Ranks: []RDMARankAssignment{{Rank: 0, Machine: "a"}, {Rank: 1, Machine: "b"}}}
	scheds := map[string]NodeScheduleState{"a": {}, "b": {Taints: []Taint{TaintNoLocalWorkloads}}}
	err := g.CheckCloudBrokerPlacement(scheds)
	if !errors.Is(err, rootdomain.ErrLocalWorkloadsDisabled) || !strings.Contains(err.Error(), `rank 1 on "b"`) {
		t.Fatalf("want refusal of rank 1, got %v", err)
	}
}
