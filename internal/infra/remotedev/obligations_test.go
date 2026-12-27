// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// verifiedBridge adds verified teardown to inProcBridge: the VM host's Delete answering nil is
// the 204. refuse simulates an unreachable VM host or a non-204 answer.
type verifiedBridge struct {
	*inProcBridge
	mu       sync.Mutex
	refuse   bool
	verified []string
}

func (b *verifiedBridge) UnbindVerified(ctx context.Context, rb RemoteBind, reason string) error {
	b.mu.Lock()
	refuse := b.refuse
	b.mu.Unlock()
	if refuse {
		return errors.New("vm host unreachable")
	}
	if err := b.host.Delete(ctx, rb.LeaseID, rb.Generation, rb.VMID, rb.VMInstanceID, b.aID, reason); err != nil {
		return err
	}
	b.mu.Lock()
	b.verified = append(b.verified, rb.LeaseID)
	b.mu.Unlock()
	return nil
}

func (b *verifiedBridge) setRefuse(v bool) {
	b.mu.Lock()
	b.refuse = v
	b.mu.Unlock()
}

// The obligation is persisted before POST /bridges and cleared only after verified teardown.
func TestObligationRecordedBeforeBindAndClearedOnVerifiedTeardown(t *testing.T) {
	r := newRemoteEnv(t)
	path := filepath.Join(t.TempDir(), "obligations.json")
	obls, err := OpenObligationStore(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	vb := &verifiedBridge{inProcBridge: r.bridge}
	r.e.m.SetRemoteBridge(vb)
	r.e.m.SetObligations(obls)
	var atBind []CleanupObligation
	r.bridge.onBind = func(RemoteBind) {
		reloaded, err := OpenObligationStore(path, nil)
		if err != nil {
			t.Error(err)
			return
		}
		atBind = reloaded.List()
	}
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	ctx := context.Background()
	l, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(atBind) != 1 || atBind[0].LeaseID != l.LeaseID || atBind[0].VMNodeID != "node-b" || atBind[0].VMInstanceID != "inst-1" {
		t.Fatalf("obligation on disk at bind time = %+v", atBind)
	}
	// unverified teardown keeps the obligation
	vb.setRefuse(true)
	if err := r.e.m.Unlease(ctx, devs[0].ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if len(obls.List()) != 1 {
		t.Fatal("obligation cleared without verified teardown")
	}
	// reconciliation drives it to verified teardown and clears it
	vb.setRefuse(false)
	eventually(t, func() bool { return len(r.e.m.ReconcileObligations(ctx)) == 0 && len(obls.List()) == 0 }, "obligation cleared after verified teardown")
	if _, _, ok := r.host.Get(l.LeaseID); ok {
		t.Fatal("vm host bridge still bound")
	}
}

// A device node that restarts mid-lease reloads its obligations and drives the VM host to verified
// teardown without resuming the old lease; the old create can never bind again.
func TestObligationRestartReconciliation(t *testing.T) {
	r := newRemoteEnv(t)
	path := filepath.Join(t.TempDir(), "obligations.json")
	obls, err := OpenObligationStore(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.e.m.SetObligations(obls)
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	ctx := context.Background()
	l, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.host.Get(l.LeaseID); !ok {
		t.Fatal("bridge not bound")
	}

	// "restart": a fresh manager with the same obligation file and the same VM host
	e2 := newEnv(t, nil)
	obls2, err := OpenObligationStore(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(obls2.List()) != 1 {
		t.Fatalf("obligations after restart = %+v", obls2.List())
	}
	vb := &verifiedBridge{inProcBridge: &inProcBridge{host: r.host, aID: "node-a"}}
	e2.m.SetRemoteBridge(vb)
	e2.m.SetObligations(obls2)
	if left := e2.m.ReconcileObligations(ctx); len(left) != 0 {
		t.Fatalf("outstanding after reconciliation = %+v", left)
	}
	if _, _, ok := r.host.Get(l.LeaseID); ok {
		t.Fatal("old bridge still bound after reconciliation")
	}
	if len(vb.verified) != 1 || vb.verified[0] != l.LeaseID {
		t.Fatalf("verified teardowns = %v", vb.verified)
	}
	if obls3, _ := OpenObligationStore(path, nil); len(obls3.List()) != 0 {
		t.Fatal("obligation still on disk")
	}
}

// Pending reports outstanding obligations of a session, so its release waits.
func TestObligationPendingBySession(t *testing.T) {
	s, _ := OpenObligationStore("", nil)
	if err := s.Record(CleanupObligation{DeviceKey: "k", SessionID: "s1", LeaseID: "l1", LeaseGeneration: 3}); err != nil {
		t.Fatal(err)
	}
	if !s.Pending("k", "s1") || s.Pending("k", "s2") {
		t.Fatal("pending by session")
	}
	_ = s.Clear("l1", 2) // other generation: kept
	if !s.Pending("k", "s1") {
		t.Fatal("cleared by a different generation")
	}
	_ = s.Clear("l1", 3)
	if s.Pending("k", "s1") {
		t.Fatal("not cleared")
	}
}
