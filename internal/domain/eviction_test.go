// SPDX-License-Identifier: Apache-2.0
package domain

import "testing"

func TestParseVMTolerationsAndAdmission(t *testing.T) {
	ephemPeer := EvictionPeer{Name: "workstation-1", Ephemeral: true}
	permPeer := EvictionPeer{Name: "inference-2", Ephemeral: false}
	taintedPerm := EvictionPeer{
		Name:   "inference-1",
		Taints: []EvictionTaint{{Key: "workload", Value: "llm", Effect: "NoExecute"}},
	}

	// Ordinary untagged VM cannot move onto ephemeral node unless explicitly tolerated or evictable.
	if ok, _ := PeerAdmitsVM(ephemPeer, []string{"web"}); ok {
		t.Fatal("expected ordinary VM to be rejected from ephemeral peer")
	}
	if ok, _ := PeerAdmitsVM(permPeer, []string{"web"}); !ok {
		t.Fatal("expected ordinary VM to be admitted on permanent peer")
	}

	// Evictable / overflow VM automatically tolerates ephemeral=true:NoSchedule.
	if ok, _ := PeerAdmitsVM(ephemPeer, []string{"evictable"}); !ok {
		t.Fatal("expected evictable VM to be admitted onto ephemeral peer")
	}
	if ok, _ := PeerAdmitsVM(ephemPeer, []string{"overflow"}); !ok {
		t.Fatal("expected overflow VM to be admitted onto ephemeral peer")
	}
	if ok, _ := PeerAdmitsVM(ephemPeer, []string{"tolerate:ephemeral=true:NoSchedule"}); !ok {
		t.Fatal("expected explicit toleration tag to be admitted onto ephemeral peer")
	}

	// Cordoned/draining peer never admits.
	if ok, _ := PeerAdmitsVM(EvictionPeer{Name: "inference-2", Cordoned: true}, []string{"evictable"}); ok {
		t.Fatal("cordoned peer must not admit")
	}

	// Taint penalty scoring for PreferNoSchedule.
	ok, pen := PeerAdmitsVM(EvictionPeer{
		Name:   "inference-2",
		Taints: []EvictionTaint{{Key: "busy", Effect: "PreferNoSchedule"}},
	}, []string{"web"})
	if !ok || pen != 10 {
		t.Fatalf("PeerAdmitsVM PreferNoSchedule = (%v, %d), want (true, 10)", ok, pen)
	}

	_ = taintedPerm
}

func TestShouldEvictForTaints(t *testing.T) {
	noExec := []EvictionTaint{{Key: "gpu", Value: "exclusive", Effect: "NoExecute"}}
	noSchedOnly := []EvictionTaint{{Key: "gpu", Value: "exclusive", Effect: "NoSchedule"}}

	if ShouldEvictForTaints(noExec, []string{"pinned", "evictable"}) {
		t.Fatal("pinned VM must never be automatically evicted")
	}
	if ShouldEvictForTaints(noExec, []string{"evict=never"}) {
		t.Fatal("evict=never VM must never be automatically evicted")
	}
	if !ShouldEvictForTaints(noExec, []string{"evictable"}) {
		t.Fatal("expected untolerated NoExecute taint to evict non-pinned VM")
	}
	if ShouldEvictForTaints(noExec, []string{"tolerate:gpu=exclusive:NoExecute"}) {
		t.Fatal("expected tolerated NoExecute taint not to evict VM")
	}
	if ShouldEvictForTaints(noExec, []string{"tolerate-gpu"}) {
		t.Fatal("expected dash-syntax tolerate-gpu tag not to evict VM")
	}
	if ShouldEvictForTaints(noSchedOnly, []string{"web"}) {
		t.Fatal("NoSchedule taint alone must not evict already-running VM")
	}
	if !ShouldEvictForTaints(nil, []string{"web"}) {
		t.Fatal("explicit drain (empty source taints) should evict non-pinned VM")
	}
}
