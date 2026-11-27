package service

import (
	"testing"
	"time"
)

// The two machines apply deferByRule to the same pair of requests, each with its own look at the
// gap (the other machine's request arrives a little later or earlier than it was made). Whatever
// the gaps, once a lease is older than leaseTieBound exactly one machine defers; before it, the
// first request goes first and exactly one defers except in the state the margin can make, where
// both do.
func TestDeferRuleHasNoStallPastTheBound(t *testing.T) {
	const latency = 40 * time.Millisecond
	bothBefore := 0
	for x := -2 * leaseTieMargin; x <= 2*leaseTieMargin; x += 5 * time.Millisecond {
		// x: how much later machine B's job asked than A's; each side sees the other's lease
		// arrive after its own latency
		dA, dB := x+latency, -x+latency
		a, b := deferByRule(true, dA, 5*time.Second), deferByRule(false, dB, 5*time.Second)
		if a && b {
			bothBefore++
		}
		old := leaseTieBound + time.Second
		if a, b := deferByRule(true, dA, old), deferByRule(false, dB, old); a == b {
			t.Fatalf("gap %v past the bound: A defers %v, B defers %v (exactly one must)", x, a, b)
		}
	}
	if bothBefore == 0 {
		t.Error("the state the bound guards against (both defer at a gap at the margin) was never produced: the test no longer tests it")
	}
	// the stream case: a lease that arrived long after the job asked is deferred only while young
	if !deferByRule(false, 10*time.Second, time.Second) || deferByRule(false, -10*time.Second, time.Second) {
		t.Error("the request made first does not go first")
	}
}
