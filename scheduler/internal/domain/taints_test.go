// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"reflect"
	"testing"
)

func TestTaintsTolerationsEphemeralAndDrain(t *testing.T) {
	t.Parallel()
	ephemTol, err := ParseToleration("ephemeral=true:NoSchedule")
	if err != nil {
		t.Fatalf("ParseToleration: %v", err)
	}
	prefTol, err := ParseToleration("noisy:PreferNoSchedule")
	if err != nil {
		t.Fatalf("ParseToleration pref: %v", err)
	}

	laptop := NodeScheduleState{
		Name:      "laptop-dev",
		Ephemeral: true,
		Taints:    []Taint{{Key: "noisy", Effect: EffectPreferNoSchedule}},
	}
	vote, lead, vip, sole := NodeRoleCapabilities(laptop)
	if vote || lead || vip || sole {
		t.Fatalf("ephemeral node must have all governance/state flags false: %v %v %v %v", vote, lead, vip, sole)
	}

	// Job without ephemeral toleration is rejected.
	if ok, _, _, _ := EvaluateTaints(laptop, nil); ok {
		t.Fatal("untolerated ephemeral node must reject ordinary job")
	}

	// Job tolerating ephemeral (but not PreferNoSchedule) is admitted with penalty.
	ok, pen, evict, _ := EvaluateTaints(laptop, []Toleration{ephemTol})
	if !ok || pen != 10 || evict {
		t.Fatalf("expected admitted with penalty=10, got ok=%v pen=%d evict=%v", ok, pen, evict)
	}

	// Tolerating both eliminates penalty.
	ok, pen, _, _ = EvaluateTaints(laptop, []Toleration{ephemTol, prefTol})
	if !ok || pen != 0 {
		t.Fatalf("expected zero penalty when both tolerated, got ok=%v pen=%d", ok, pen)
	}

	// Cordon + NoExecute drain behavior: preemptible & untolerated NoExecute evict immediately;
	// ordinary jobs draining finish gracefully.
	draining := NodeScheduleState{
		Name:     "worker-a",
		Cordoned: true,
		Draining: true,
		Taints:   []Taint{{Key: "maintenance", Effect: EffectNoExecute}},
	}
	maintTol, _ := ParseToleration("maintenance:NoExecute")
	evictIDs, waitIDs := PlanNodeDrain(draining, []DrainCandidate{
		{JobID: "ordinary-tolerated", Preemptible: false, Tolerations: []Toleration{maintTol}},
		{JobID: "ordinary-untolerated", Preemptible: false},
		{JobID: "backfill-preemptible", Preemptible: true, Tolerations: []Toleration{maintTol}},
	})
	if !reflect.DeepEqual(evictIDs, []string{"ordinary-untolerated", "backfill-preemptible"}) {
		t.Errorf("evictImmediate = %v", evictIDs)
	}
	if !reflect.DeepEqual(waitIDs, []string{"ordinary-tolerated"}) {
		t.Errorf("waitGraceful = %v", waitIDs)
	}
}
