// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// inProcBridge is node A's RemoteBridge talking straight to node B's
// BridgeHost, with the transport peer IDs the HTTP layer would pin.
type inProcBridge struct {
	host     *BridgeHost
	aID      string
	mu       sync.Mutex
	unbinds  []string
	failBind error
	onBind   func(RemoteBind)
}

func (b *inProcBridge) Bind(ctx context.Context, rb RemoteBind) (string, error) {
	if b.onBind != nil {
		b.onBind(rb)
	}
	if b.failBind != nil {
		return "", b.failBind
	}
	return b.host.Create(ctx, BridgeSpec{LeaseID: rb.LeaseID, Generation: rb.Generation, DeviceID: rb.DeviceID, DeviceNodeID: b.aID,
		VMID: rb.VMID, VMInstanceID: rb.VMInstanceID, BridgeToken: rb.BridgeToken, ExpiresAt: rb.ExpiresAt}, b.aID)
}

func (b *inProcBridge) Update(ctx context.Context, rb RemoteBind, exp time.Time, _ *nexusv1.PeerCallerIdentity) error {
	_, err := b.host.Update(ctx, rb.LeaseID, rb.Generation, rb.VMID, rb.VMInstanceID, exp, b.aID)
	return err
}

func (b *inProcBridge) Unbind(ctx context.Context, rb RemoteBind, _ string) {
	b.mu.Lock()
	b.unbinds = append(b.unbinds, rb.LeaseID)
	b.mu.Unlock()
	_ = b.host.Delete(ctx, rb.LeaseID, rb.Generation, rb.VMID, rb.VMInstanceID, b.aID, "")
}

func (b *inProcBridge) unbound(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, u := range b.unbinds {
		if u == id {
			return true
		}
	}
	return false
}

type remoteEnv struct {
	e      *testEnv
	host   *BridgeHost
	vms    *fakeBridgeVMs
	bridge *inProcBridge
}

func newRemoteEnv(t *testing.T) *remoteEnv {
	e := newEnv(t, nil)
	vms := &fakeBridgeVMs{vms: map[string]BridgeVM{}}
	vms.set(BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	toCheck := func(s BridgeSpec) RemoteCheck {
		return RemoteCheck{LeaseID: s.LeaseID, Generation: s.Generation, DeviceID: s.DeviceID, VMID: s.VMID, VMInstanceID: s.VMInstanceID, VMNodeID: "node-b", BridgeToken: s.BridgeToken}
	}
	host, err := NewBridgeHost(BridgeHostOptions{
		LiveVM: vms.live,
		Confirm: func(_ context.Context, s BridgeSpec) (bool, time.Time, error) {
			exp, err := e.m.ConfirmRemote(toCheck(s), "node-b")
			return err == nil, exp, err
		},
		OpenStream: func(_ context.Context, s BridgeSpec) (io.ReadWriteCloser, error) {
			run, err := e.m.AttachRemoteStream(toCheck(s), "node-b")
			if err != nil {
				return nil, err
			}
			c1, c2 := net.Pipe()
			go run(c2)
			return c1, nil
		},
		NotifyEnded: func(_ context.Context, s BridgeSpec, reason string) {
			_ = e.m.RemoteEnded(RemoteCheck{LeaseID: s.LeaseID, Generation: s.Generation, VMID: s.VMID, VMInstanceID: s.VMInstanceID, BridgeToken: s.BridgeToken}, "node-b", reason)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	br := &inProcBridge{host: host, aID: "node-a"}
	e.m.SetRemoteBridge(br)
	return &remoteEnv{e: e, host: host, vms: vms, bridge: br}
}

func remoteTarget() *RemoteVMTarget {
	return &RemoteVMTarget{NodeID: "node-b", VMID: "vm-b", InstanceID: "inst-1"}
}

func TestRemoteLeaseBridgesDataAcrossNodes(t *testing.T) {
	r := newRemoteEnv(t)
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	ctx := context.Background()
	l, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if l.Endpoint == "" || l.VMID != "vm-b" {
		t.Fatalf("lease = %+v", l)
	}
	conn, err := net.DialTimeout("tcp", l.Endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	open := c.expect(msgStreamOpen)
	id := uint32(open["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	if _, err := conn.Write([]byte("host:version")); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-c.bin:
		if binary.BigEndian.Uint32(b) != id || string(b[4:]) != "host:version" {
			t.Fatalf("device got %q", b)
		}
	case <-time.After(waitFor):
		t.Fatal("no bytes reached the device")
	}
	c.sendData(id, []byte("OKAY"))
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OKAY" {
		t.Fatalf("vm got %q %v", buf, err)
	}

	// extend moves B's expiry too
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	if _, err := r.e.m.ExtendIf(ctx, ExtendRequest{DeviceID: devs[0].ID, ExpiresAt: exp}, nil); err != nil {
		t.Fatal(err)
	}
	if s, _, ok := r.host.Get(l.LeaseID); !ok || !s.ExpiresAt.Equal(exp) {
		t.Fatalf("vm host expiry = %v, want %v", s.ExpiresAt, exp)
	}

	// unlease on A tears down B's listener
	if err := r.e.m.Unlease(ctx, devs[0].ID); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { _, _, ok := r.host.Get(l.LeaseID); return !ok }, "vm host bridge torn down")
}

// Streams are refused while A's reservation is pending; /confirm is allowed.
// A failed bind rolls the lease back and unbinds best effort.
func TestRemoteLeasePendingAndRollback(t *testing.T) {
	r := newRemoteEnv(t)
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	ctx := context.Background()
	var sawPending bool
	r.bridge.onBind = func(rb RemoteBind) {
		chk := RemoteCheck{LeaseID: rb.LeaseID, Generation: rb.Generation, DeviceID: rb.DeviceID, VMID: rb.VMID, VMInstanceID: rb.VMInstanceID, VMNodeID: "node-b", BridgeToken: rb.BridgeToken}
		if _, err := r.e.m.AttachRemoteStream(chk, "node-b"); !errors.Is(err, ErrRemotePending) {
			t.Errorf("stream while pending: %v", err)
		}
		if _, err := r.e.m.ConfirmRemote(chk, "node-b"); err != nil {
			t.Errorf("confirm while pending: %v", err)
		}
		if _, err := r.e.m.ConfirmRemote(chk, "node-c"); !errors.Is(err, ErrRemoteUnauthorizedPeer) {
			t.Errorf("confirm from wrong peer: %v", err)
		}
		bad := chk
		bad.BridgeToken = "nope"
		if _, err := r.e.m.ConfirmRemote(bad, "node-b"); !errors.Is(err, ErrRemoteInvalidToken) {
			t.Errorf("confirm with bad token: %v", err)
		}
		sawPending = true
	}
	r.bridge.failBind = errors.New("vm host timed out")
	if _, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour}); err == nil {
		t.Fatal("lease succeeded with a failed bind")
	}
	if !sawPending {
		t.Fatal("bind not called")
	}
	if d, _ := r.e.m.Get(devs[0].ID); d.Lease != nil {
		t.Fatal("failed bind left a lease")
	}
	eventually(t, func() bool {
		r.bridge.mu.Lock()
		defer r.bridge.mu.Unlock()
		return len(r.bridge.unbinds) == 1
	}, "best-effort unbind after a failed bind")

	// the device is free again and the next lease binds
	r.bridge.failBind, r.bridge.onBind = nil, nil
	l, err := r.e.m.Lease(ctx, LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	// a VM stop on B ends A's lease without A calling B back
	r.host.ReleaseVM(ctx, "vm-b")
	eventually(t, func() bool { d, _ := r.e.m.Get(devs[0].ID); return d.Lease == nil }, "device node lease ended by the vm host")
	time.Sleep(20 * time.Millisecond)
	if r.bridge.unbound(l.LeaseID) {
		t.Fatal("device node called the vm host back for a lease the vm host ended")
	}
}

func TestRemoteLeaseTunnelDisconnectUnbinds(t *testing.T) {
	r := newRemoteEnv(t)
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	l, err := r.e.m.Lease(context.Background(), LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.ws.Close()
	eventually(t, func() bool { _, _, ok := r.host.Get(l.LeaseID); return !ok }, "vm host bridge torn down on tunnel disconnect")
	if _, err := r.e.m.Lease(context.Background(), LeaseRequest{DeviceID: devs[0].ID, RemoteVM: &RemoteVMTarget{NodeID: "node-b"}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("incomplete remote target: %v", err)
	}
}
