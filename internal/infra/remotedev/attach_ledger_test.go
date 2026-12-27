// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"errors"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func testBinding() AttachBinding {
	return AttachBinding{
		TransportPeer: "node-b", CallerSubject: "oidc:alice", CallerOrigin: "node-b",
		WorkerPrincipal: "agent:w", Target: AttachTarget{JobID: "j1", AttemptID: "a1"},
		DeviceID: "dev1", ExpectedOwner: "oidc:alice", ExpectedKind: "phone", ExpectedRegistrationEpoch: 3,
	}
}

func TestAttachTargetValid(t *testing.T) {
	cases := []struct {
		t    AttachTarget
		want bool
	}{
		{AttachTarget{VMID: "v", VMInstanceID: "i"}, true},
		{AttachTarget{JobID: "j", AttemptID: "a"}, true},
		{AttachTarget{VMID: "v"}, false},
		{AttachTarget{JobID: "j"}, false},
		{AttachTarget{VMID: "v", VMInstanceID: "i", JobID: "j", AttemptID: "a"}, false},
		{AttachTarget{}, false},
	}
	for _, c := range cases {
		if got := c.t.Valid(); got != c.want {
			t.Errorf("%+v: Valid() = %v, want %v", c.t, got, c.want)
		}
	}
}

func TestAttachLedgerReplayReturnsOriginalWithFirstWriteTTL(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := NewAttachLedger(clk.now)
	b := testBinding()
	rec, fresh, err := l.Begin("r1", b, time.Minute)
	if err != nil || !fresh {
		t.Fatalf("Begin = %v, fresh %v", err, fresh)
	}
	if !l.Commit("r1", "L1", 7, "10.0.0.1:5555") {
		t.Fatal("Commit refused")
	}
	clk.t = clk.t.Add(30 * time.Second)
	again, fresh, err := l.Begin("r1", b, time.Hour)
	if err != nil || fresh {
		t.Fatalf("replay = %v, fresh %v", err, fresh)
	}
	if again.LeaseID != "L1" || again.Generation != 7 || !again.ExpiresAt.Equal(rec.ExpiresAt) {
		t.Fatalf("replay = %+v, want original lease and expiry %v", again, rec.ExpiresAt)
	}
	if !l.Committed("L1") {
		t.Fatal("Committed(L1) = false")
	}
}

func TestAttachLedgerChangedInputsConflict(t *testing.T) {
	l := NewAttachLedger(nil)
	b := testBinding()
	if _, _, err := l.Begin("r1", b, time.Minute); err != nil {
		t.Fatal(err)
	}
	l.Commit("r1", "L1", 1, "")
	for name, mut := range map[string]func(*AttachBinding){
		"worker": func(x *AttachBinding) { x.WorkerPrincipal = "agent:other" },
		"target": func(x *AttachBinding) { x.Target.AttemptID = "a2" },
		"serial": func(x *AttachBinding) { x.ExpectedSerial = "S" },
		"epoch":  func(x *AttachBinding) { x.ExpectedRegistrationEpoch = 4 },
		"peer":   func(x *AttachBinding) { x.TransportPeer = "node-c" },
		"caller": func(x *AttachBinding) { x.CallerSubject = "oidc:bob" },
		"owner":  func(x *AttachBinding) { x.ExpectedOwner = "oidc:bob" },
		"kind":   func(x *AttachBinding) { x.ExpectedKind = "tablet" },
		"device": func(x *AttachBinding) { x.DeviceID = "dev2" },
		"origin": func(x *AttachBinding) { x.CallerOrigin = "node-c" },
	} {
		c := b
		mut(&c)
		if _, _, err := l.Begin("r1", c, time.Minute); !errors.Is(err, ErrRequestIDConflict) {
			t.Errorf("%s changed: err = %v, want ErrRequestIDConflict", name, err)
		}
	}
}

func TestAttachLedgerEndedNeverReleases(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := NewAttachLedger(clk.now)
	b := testBinding()

	// Released.
	l.Begin("r1", b, time.Minute)
	l.Commit("r1", "L1", 1, "")
	if !l.EndLease("L1") {
		t.Fatal("EndLease found nothing")
	}
	if _, _, err := l.Begin("r1", b, time.Minute); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("after release: %v", err)
	}
	if l.Committed("L1") {
		t.Fatal("released lease reads committed")
	}

	// Expired.
	l.Begin("r2", b, time.Minute)
	l.Commit("r2", "L2", 1, "")
	clk.t = clk.t.Add(2 * time.Minute)
	if l.Committed("L2") {
		t.Fatal("expired lease reads committed")
	}
	if _, _, err := l.Begin("r2", b, time.Minute); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("after expiry: %v", err)
	}

	// Cancelled before commit; a late commit is refused.
	l.Begin("r3", b, time.Minute)
	l.Cancel("r3")
	if l.Commit("r3", "L3", 1, "") {
		t.Fatal("commit after cancel accepted")
	}
	if _, _, err := l.Begin("r3", b, time.Minute); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("after cancel: %v", err)
	}
}

func TestAttachLedgerPendingNeverReserves(t *testing.T) {
	l := NewAttachLedger(nil)
	b := testBinding()
	l.Begin("r1", b, time.Minute)
	if _, fresh, err := l.Begin("r1", b, time.Minute); !errors.Is(err, ErrAttachPending) || fresh {
		t.Fatalf("pending replay = %v fresh %v, want ErrAttachPending", err, fresh)
	}
	ch := l.Wait("r1")
	if ch == nil {
		t.Fatal("Wait returned nil for pending request")
	}
	l.Commit("r1", "L1", 1, "")
	select {
	case <-ch:
	default:
		t.Fatal("Wait channel not closed on commit")
	}
	if l.Wait("r1") != nil {
		t.Fatal("Wait non-nil after commit")
	}
}

func TestAttachLedgerCommitAfterExpiryRefused(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := NewAttachLedger(clk.now)
	l.Begin("r1", testBinding(), time.Second)
	clk.t = clk.t.Add(2 * time.Second)
	if l.Commit("r1", "L1", 1, "") {
		t.Fatal("commit of an expired reservation accepted")
	}
}

func TestAttachLedgerCancelPendingKeepsCommitted(t *testing.T) {
	l := NewAttachLedger(nil)
	b := testBinding()
	l.Begin("r1", b, time.Minute)
	l.Commit("r1", "L1", 1, "")
	l.Begin("r2", b, time.Minute)
	if n := l.CancelPending(); n != 1 {
		t.Fatalf("CancelPending = %d, want 1", n)
	}
	if !l.Committed("L1") {
		t.Fatal("committed lease dropped on restart")
	}
	if _, _, err := l.Begin("r2", b, time.Minute); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("cancelled pending: %v", err)
	}
}
