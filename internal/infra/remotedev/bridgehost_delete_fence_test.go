// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A DELETE that arrives before its create durably fences the tuple: it
// answers success (204) without knowing the device id, and the late create
// never binds, even after a restart.
func TestBridgeHostDeleteBeforeCreateFencesDurably(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fences.json")
	h, vms, fw, a := newTestBridgeHost(t, path)
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 2
	ctx := context.Background()
	if err := h.Delete(ctx, "rdl_1", 2, "vm1", "i1", "node-a", "owner releasing"); err != nil {
		t.Fatalf("delete before create: %v", err)
	}
	// idempotent
	if err := h.Delete(ctx, "rdl_1", 2, "vm1", "i1", "node-a", ""); err != nil {
		t.Fatalf("repeated delete: %v", err)
	}
	if _, err := h.Create(ctx, testSpec("rdl_1", 2, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("late create after delete: %v", err)
	}
	if fw.count() != 0 {
		t.Fatal("late create bound a listener")
	}
	h.Close()
	h2, vms2, _, a2 := newTestBridgeHost(t, path)
	vms2.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a2.reserved["rdl_1"] = 2
	if _, err := h2.Create(ctx, testSpec("rdl_1", 2, "vm1", "i1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("late create after restart: %v", err)
	}
	// another peer's lease with the same id is not fenced by node-a's DELETE
	if h2.deleteFencedLocked(BridgeSpec{LeaseID: "rdl_1", Generation: 2, DeviceNodeID: "node-c"}, "node-c") {
		t.Fatal("delete fence leaked to another peer")
	}
}

// A DELETE that overtakes an already-confirmed create (the create is past the
// device node's confirm but not yet bound) fences it: DELETE answers success
// and the create fails to bind.
func TestBridgeHostDeleteOvertakesConfirmedCreate(t *testing.T) {
	h, vms, fw, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	ctx := context.Background()
	confirmed := make(chan struct{})
	release := make(chan struct{})
	h.opts.Confirm = func(c context.Context, s BridgeSpec) (bool, time.Time, error) {
		ok, exp, err := a.confirm(c, s)
		close(confirmed)
		<-release
		return ok, exp, err
	}
	errc := make(chan error, 1)
	go func() {
		_, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a")
		errc <- err
	}()
	<-confirmed
	delc := make(chan error, 1)
	go func() { delc <- h.Delete(ctx, "rdl_1", 1, "vm1", "i1", "node-a", "") }()
	// DELETE waits for the in-flight create to roll back before its 204.
	select {
	case err := <-delc:
		t.Fatalf("delete answered before the in-flight create finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-errc; !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("overtaken create: %v", err)
	}
	if err := <-delc; err != nil {
		t.Fatalf("delete overtaking create: %v", err)
	}
	if _, _, ok := h.Get("rdl_1"); ok {
		t.Fatal("overtaken create bound")
	}
	if fw.count() != 0 {
		t.Fatal("firewall rule left by the overtaken create")
	}
}

// A verified DELETE joins every stream goroutine of the bridge before it
// returns: no socket of the bridge is still open afterwards.
func TestBridgeHostDeleteJoinsStreams(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	ctx := context.Background()
	ep, err := h.Create(ctx, testSpec("rdl_1", 1, "vm1", "i1"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", ep)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	h.mu.Lock()
	b := h.bridges["rdl_1"]
	h.mu.Unlock()
	if err := h.Delete(ctx, "rdl_1", 1, "vm1", "i1", "node-a", ""); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	n := len(b.conns)
	h.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d sockets open after verified delete", n)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("socket still served after verified delete")
	}
}

// A DELETE waiting on an in-flight create gives up with the caller's context
// (no verified 204), never answering success early.
func TestBridgeHostDeleteWaitHonoursContext(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vms.set(BridgeVM{ID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1"})
	a.reserved["rdl_1"] = 1
	confirmed := make(chan struct{})
	release := make(chan struct{})
	h.opts.Confirm = func(c context.Context, s BridgeSpec) (bool, time.Time, error) {
		ok, exp, err := a.confirm(c, s)
		close(confirmed)
		<-release
		return ok, exp, err
	}
	errc := make(chan error, 1)
	go func() {
		_, err := h.Create(context.Background(), testSpec("rdl_1", 1, "vm1", "i1"), "node-a")
		errc <- err
	}()
	<-confirmed
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.Delete(ctx, "rdl_1", 1, "vm1", "i1", "node-a", ""); err == nil {
		t.Fatal("delete answered success while a create was still binding")
	}
	close(release)
	if err := <-errc; !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("create after fenced delete: %v", err)
	}
}
