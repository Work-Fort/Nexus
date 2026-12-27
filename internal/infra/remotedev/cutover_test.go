// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"sync"
	"testing"
)

// fakeCutover models the replicated cutover barriers.
type fakeCutover struct {
	mu        sync.Mutex
	st        CutoverState
	applied   uint64
	capable   map[string]bool // node -> recorded capability
	nodes     []string        // non-removed nodes
	witnesses map[string]bool
	covered   map[string]uint64
}

func (f *fakeCutover) driver(m *Manager, self string, leader bool) *CutoverDriver {
	return &CutoverDriver{
		Manager: m, SelfID: self, Witness: f.witnesses[self],
		State: func() (CutoverState, error) { f.mu.Lock(); defer f.mu.Unlock(); return f.st, nil },
		Readiness: func(id string) (bool, bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			prep, act := true, f.st.State == "preparing" && f.st.CutoverID == id
			for _, n := range f.nodes {
				if !f.capable[n] {
					return false, false, nil
				}
				if !f.witnesses[n] && f.covered[n] < f.st.PreparingIndex+1 {
					act = false
				}
			}
			return prep, act, nil
		},
		Covered: func(string) (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			_, ok := f.covered[self]
			return ok, nil
		},
		AppliedIndex: func() uint64 { f.mu.Lock(); defer f.mu.Unlock(); return f.applied },
		IsLeader:     func() bool { return leader },
		Prepare: func(_ context.Context, id string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.applied++
			f.st = CutoverState{CutoverID: id, State: "preparing", PreparingIndex: f.applied}
			return nil
		},
		Activate: func(context.Context, string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.st.State = "active"
			return nil
		},
		RecordCoverage: func(_ context.Context, _ string, at uint64) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.applied++
			f.covered[self] = f.applied
			return nil
		},
		NewID: func() string { return "rdc_1" },
	}
}

// With a witness present, the leader prepares once every replica (witness
// included) records the capability, each workload node records coverage, and
// activation waits for every non-witness node's barrier.
func TestCutoverDriverWithWitness(t *testing.T) {
	f := &fakeCutover{capable: map[string]bool{"a": true, "b": true}, nodes: []string{"a", "b", "w"},
		witnesses: map[string]bool{"w": true}, covered: map[string]uint64{}}
	a, b := f.driver(nil, "a", true), f.driver(nil, "b", false)
	ctx := context.Background()
	a.Step(ctx)
	if f.st.State != "" {
		t.Fatal("prepared before the witness recorded the capability")
	}
	f.capable["w"] = true
	a.Step(ctx) // prepare
	if f.st.State != "preparing" {
		t.Fatalf("state = %+v", f.st)
	}
	a.Step(ctx) // a covers; b not yet
	if f.st.State != "preparing" {
		t.Fatal("activated without b's coverage barrier")
	}
	b.Step(ctx)
	if !a.Step(ctx) && f.st.State != "active" {
		t.Fatalf("not active: %+v", f.st)
	}
	if !a.Step(ctx) {
		t.Fatal("driver does not report active")
	}
}

// A registration that arrives after the preparing barrier is dual-written;
// the backfill claims every device registered before it, so coverage is
// recorded only once every local device is owned in the cluster.
func TestCutoverBackfillCoversPreExistingTunnels(t *testing.T) {
	e := newEnv(t, nil)
	own := newFakeOwnership()
	gate := &gatedOwnership{fakeOwnership: own}
	e.m.SetOwnership(gate, "node-a")
	c := e.dial("alice")
	pre := c.register(adb("s1")) // legacy: not claimed
	if _, ok, _ := own.Read(context.Background(), DeviceKey("alice", "adb", "s1")); ok {
		t.Fatal("claimed before the cutover")
	}
	gate.set(true) // preparing applied
	c.register(adb("s1"), adb("s2"))
	if r := own.row(DeviceKey("alice", "adb", "s2")); !r.Active {
		t.Fatal("registration under preparing not dual-written")
	}
	f := &fakeCutover{st: CutoverState{CutoverID: "rdc_1", State: "preparing", PreparingIndex: 1}, applied: 1,
		capable: map[string]bool{"node-a": true}, nodes: []string{"node-a"}, covered: map[string]uint64{}}
	f.driver(e.m, "node-a", true).Step(context.Background())
	r := own.row(DeviceKey("alice", "adb", "s1"))
	if !r.Active || r.DeviceID != pre[0].ID {
		t.Fatalf("pre-existing device not backfilled: %+v", r)
	}
	if _, ok := f.covered["node-a"]; !ok {
		t.Fatal("coverage not recorded after backfill")
	}
	if f.st.State != "active" {
		t.Fatalf("state = %+v", f.st)
	}
}

// gatedOwnership switches ownership on like the replicated cutover state does.
type gatedOwnership struct {
	*fakeOwnership
	mu sync.Mutex
	on bool
}

func (g *gatedOwnership) set(on bool) { g.mu.Lock(); g.on = on; g.mu.Unlock() }
func (g *gatedOwnership) Enabled() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.on
}
