// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
)

// framesUntil collects text frames from c, in arrival order, until done says
// enough.
func framesUntil(t *testing.T, c *client, done func([]map[string]any) bool) []map[string]any {
	t.Helper()
	var got []map[string]any
	deadline := time.After(waitFor)
	for !done(got) {
		select {
		case m := <-c.text:
			got = append(got, m)
		case <-deadline:
			t.Fatalf("timed out; frames so far: %v", got)
		}
	}
	return got
}

func indexOf(frames []map[string]any, pred func(map[string]any) bool) int {
	for i, f := range frames {
		if pred(f) {
			return i
		}
	}
	return -1
}

// A lease granted and a TCP connection made the moment the device is
// registered still reach the client as registered -> lease_updated ->
// stream_open, on a real tunnel.
func TestTunnelOrderRegisteredLeaseStreamOpen(t *testing.T) {
	for round := range 20 {
		e := newEnv(t, nil)
		c := e.dial("alice")
		serial := fmt.Sprintf("S%d", round)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadline := time.Now().Add(waitFor)
			for time.Now().Before(deadline) {
				for _, d := range e.m.List() {
					if d.Serial != serial {
						continue
					}
					l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: d.ID})
					if err != nil {
						t.Errorf("lease: %v", err)
						return
					}
					conn, err := net.Dial("tcp", l.Endpoint)
					if err != nil {
						t.Errorf("dial: %v", err)
						return
					}
					t.Cleanup(func() { _ = conn.Close() })
					return
				}
				time.Sleep(50 * time.Microsecond)
			}
			t.Error("device never registered")
		}()
		c.send(map[string]any{"type": msgRegister, "devices": []RegisteredDevice{adb(serial)}})
		frames := framesUntil(t, c, func(f []map[string]any) bool {
			return indexOf(f, func(m map[string]any) bool { return m["type"] == msgStreamOpen }) >= 0
		})
		wg.Wait()
		reg := indexOf(frames, func(m map[string]any) bool { return m["type"] == msgRegistered })
		upd := indexOf(frames, func(m map[string]any) bool { return m["type"] == msgLeaseUpdated && m["lease"] != nil })
		open := indexOf(frames, func(m map[string]any) bool { return m["type"] == msgStreamOpen })
		if reg < 0 || upd < 0 || !(reg < upd && upd < open) {
			t.Fatalf("round %d: order registered=%d lease_updated=%d stream_open=%d: %v", round, reg, upd, open, frames)
		}
	}
}

// Concurrent same-generation extensions reach the client in commit order: the
// last lease_updated frame matches the lease's final state.
func TestTunnelOrderConcurrentExtendsCommitOrder(t *testing.T) {
	for round := range 10 {
		e := newEnv(t, nil)
		c := e.dial("alice")
		devs := c.register(adb("A"))
		id := devs[0].ID
		l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id})
		if err != nil {
			t.Fatal(err)
		}
		const n = 16
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := ExtendRequest{DeviceID: id, LeaseID: l.LeaseID, TTL: time.Duration(i+1) * time.Hour}
				if i%4 == 0 {
					req = ExtendRequest{DeviceID: id, LeaseID: l.LeaseID, UntilRevoked: true}
				}
				if _, err := e.m.ExtendIf(context.Background(), req, nil); err != nil {
					t.Errorf("extend %d: %v", i, err)
					return
				}
				mu.Lock()
				ok++
				mu.Unlock()
			}()
		}
		wg.Wait()
		want := 1 + ok // the grant plus every committed extension
		frames := framesUntil(t, c, func(f []map[string]any) bool {
			k := 0
			for _, m := range f {
				if m["type"] == msgLeaseUpdated {
					k++
				}
			}
			return k >= want
		})
		var last map[string]any
		for _, m := range frames {
			if m["type"] == msgLeaseUpdated {
				last = m
			}
		}
		d, _ := e.m.Get(id)
		if d.Lease == nil {
			t.Fatal("lease gone")
		}
		final := LeaseProto(*d.Lease)
		lease, _ := last["lease"].(map[string]any)
		gotExp, _ := lease["expires_at"].(string)
		gotUR, _ := lease["until_revoked"].(bool)
		if gotExp != final.GetExpiresAt() || gotUR != final.GetUntilRevoked() {
			t.Fatalf("round %d: last frame expires_at=%q until_revoked=%v, final lease expires_at=%q until_revoked=%v",
				round, gotExp, gotUR, final.GetExpiresAt(), final.GetUntilRevoked())
		}
	}
}

// Extensions racing a release: the ended lease_updated frame is the last one.
func TestTunnelOrderEndedFrameLast(t *testing.T) {
	for round := range 10 {
		e := newEnv(t, nil)
		c := e.dial("alice")
		id := c.register(adb("A"))[0].ID
		l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = e.m.ExtendIf(context.Background(), ExtendRequest{DeviceID: id, LeaseID: l.LeaseID, TTL: time.Duration(i+1) * time.Hour}, nil)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.m.Unlease(context.Background(), id); err != nil {
				t.Errorf("unlease: %v", err)
			}
		}()
		wg.Wait()
		frames := framesUntil(t, c, func(f []map[string]any) bool {
			return indexOf(f, func(m map[string]any) bool { return m["type"] == msgLeaseUpdated && m["lease"] == nil }) >= 0
		})
		// Drain anything else already sent: nothing may follow the ended frame.
		time.Sleep(20 * time.Millisecond)
	drain:
		for {
			select {
			case m := <-c.text:
				frames = append(frames, m)
			default:
				break drain
			}
		}
		lastIdx := -1
		for i, m := range frames {
			if m["type"] == msgLeaseUpdated {
				lastIdx = i
			}
		}
		if frames[lastIdx]["lease"] != nil {
			t.Fatalf("round %d: a lease_updated followed the ended frame: %v", round, frames)
		}
	}
}

// connectOnCommit is the in-process VM host bridge, but it connects to the
// endpoint the moment the VM host commits, before Lease returns.
type connectOnCommit struct {
	*inProcBridge
	t     *testing.T
	conns chan net.Conn
	mu    sync.Mutex
	ep    map[string]string // endpoint by lease id
}

func (b *connectOnCommit) Bind(ctx context.Context, rb RemoteBind) (string, error) {
	ep, err := b.inProcBridge.Bind(ctx, rb)
	b.mu.Lock()
	b.ep[rb.LeaseID] = ep
	b.mu.Unlock()
	return ep, err
}

func (b *connectOnCommit) Update(ctx context.Context, rb RemoteBind, exp time.Time, c *nexusv1.PeerCallerIdentity) error {
	if err := b.inProcBridge.Update(ctx, rb, exp, c); err != nil {
		return err
	}
	b.mu.Lock()
	ep := b.ep[rb.LeaseID]
	b.mu.Unlock()
	if conn, err := net.DialTimeout("tcp", ep, 2*time.Second); err == nil {
		b.conns <- conn
		// Give the stream time to open before the device node continues.
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

// A cross-node lease whose VM connects the moment the VM host commits still
// reaches the client as lease_updated before stream_open.
func TestTunnelOrderCrossNodeLeaseBeforeStreamOpen(t *testing.T) {
	r := newRemoteEnv(t)
	br := &connectOnCommit{inProcBridge: r.bridge, t: t, conns: make(chan net.Conn, 4), ep: map[string]string{}}
	r.e.m.SetRemoteBridge(br)
	t.Cleanup(func() {
		close(br.conns)
		for c := range br.conns {
			_ = c.Close()
		}
	})
	c := r.e.dial("alice")
	id := c.register(adb("A"))[0].ID
	if _, err := r.e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, RemoteVM: remoteTarget(), TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	frames := framesUntil(t, c, func(f []map[string]any) bool {
		return indexOf(f, func(m map[string]any) bool { return m["type"] == msgStreamOpen }) >= 0
	})
	upd := indexOf(frames, func(m map[string]any) bool { return m["type"] == msgLeaseUpdated && m["lease"] != nil })
	open := indexOf(frames, func(m map[string]any) bool { return m["type"] == msgStreamOpen })
	if upd < 0 || upd > open {
		t.Fatalf("lease_updated=%d stream_open=%d: %v", upd, open, frames)
	}
}
