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

func TestWithCloudBrokerTaint(t *testing.T) {
	base := []Taint{{Key: "gpu", Effect: EffectNoSchedule}}
	if got := WithCloudBrokerTaint(base, false); len(got) != 1 {
		t.Fatalf("non-broker: %v", got)
	}
	got := WithCloudBrokerTaint(base, true)
	if len(got) != 2 || got[1] != TaintCloudBroker || len(base) != 1 {
		t.Fatalf("broker: %v (base %v)", got, base)
	}
	if again := WithCloudBrokerTaint(got, true); len(again) != 2 {
		t.Fatalf("taint added twice: %v", again)
	}
}

func TestPlanSchedulingCloudBrokerTaint(t *testing.T) {
	now := time.Now()
	allTols := []Toleration{{Operator: TolerationExists}}
	nodes := []NodeCapacity{
		{Name: "broker", CapacityGiB: 64, Schedule: NodeScheduleState{Taints: []Taint{TaintCloudBroker}}},
	}
	// Ordinary job: the taint does not repel it, tolerated or not.
	if dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "j", MemoryGiB: 8}); dec.Action != ActionSchedule {
		t.Fatalf("ordinary job on broker: %+v", dec)
	}
	// Host-network job: never placed there, even tolerating everything.
	if dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "h", MemoryGiB: 8, HostNetwork: true, Tolerations: allTols}); dec.Action == ActionSchedule {
		t.Fatalf("host-network job placed on broker: %+v", dec)
	}
	nodes = append(nodes, NodeCapacity{Name: "plain", CapacityGiB: 64})
	dec := PlanScheduling(now, time.Minute, nodes, ScheduleRequest{JobID: "h", MemoryGiB: 8, HostNetwork: true})
	if dec.Action != ActionSchedule || !slices.Equal(dec.Nodes, []string{"plain"}) {
		t.Fatalf("host-network job: %+v, want plain", dec)
	}
}

func TestRankPlacementCloudBrokerTaint(t *testing.T) {
	broker := &NodeScheduleState{Taints: []Taint{TaintCloudBroker}}
	view := func(hostNet bool) *ClaimsView {
		return &ClaimsView{Machine: "broker", Schedule: broker, Job: &JobClaim{Lane: LaneBackground, HostNetwork: hostNet, Tolerations: []Toleration{{Operator: TolerationExists}}}}
	}
	ranked, _ := RankPlacement([]PlaceCandidate{{Name: "broker", View: view(false)}}, PlaceNow)
	if len(ranked) != 1 || !ranked[0].FitsNow {
		t.Fatalf("ordinary job on broker: %+v", ranked)
	}
	ranked, _ = RankPlacement([]PlaceCandidate{{Name: "broker", View: view(true)}}, PlaceNow)
	if len(ranked) != 1 || ranked[0].FitsNow || !strings.Contains(ranked[0].Reason, "cloud broker") {
		t.Fatalf("host-network job on broker: %+v", ranked)
	}
}

func TestRDMAGangCheckCloudBrokerPlacement(t *testing.T) {
	g := RDMAGangSpec{ID: "g", Ranks: []RDMARankAssignment{{Rank: 0, Machine: "a"}, {Rank: 1, Machine: "b"}}}
	scheds := map[string]NodeScheduleState{"a": {}, "b": {}}
	if err := g.CheckCloudBrokerPlacement(scheds); err != nil {
		t.Fatalf("no broker: %v", err)
	}
	scheds["b"] = NodeScheduleState{Taints: []Taint{TaintCloudBroker}}
	err := g.CheckCloudBrokerPlacement(scheds)
	if !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) || !strings.Contains(err.Error(), `rank 1 on "b"`) {
		t.Fatalf("want refusal of rank 1, got %v", err)
	}
}
