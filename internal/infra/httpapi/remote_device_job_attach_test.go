// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// noopRemoteDeviceFirewall stands in for the per-lease nftables rule.
type noopRemoteDeviceFirewall struct{}

func (noopRemoteDeviceFirewall) AllowRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}
func (noopRemoteDeviceFirewall) RevokeRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}

func jobAttachBinding(dev string) remotedev.AttachBinding {
	return remotedev.AttachBinding{DeviceID: dev, CallerOrigin: "b", TransportPeer: "b", WorkerPrincipal: "agent-w",
		Target: remotedev.AttachTarget{JobID: "job-1", AttemptID: "att-1"}}
}

// jobCaller is the caller node B relayed with its /attach.
func jobCaller(context.Context) *nexusv1.PeerCallerIdentity {
	return &nexusv1.PeerCallerIdentity{Subject: "oidc:carol", AuthMethod: "oidc", OriginNodeId: "b"}
}

// A device on node A is attached at create time to a job attempt on node B
// over the typed job target: B binds the bridge on the attempt's prepared
// network namespace, refuses streams until both A's commit and the
// attempt's start, then carries traffic; the attempt's end releases A's
// lease. Over the peer routes, end to end.
func TestCrossNodeJobAttemptAttachEndToEnd(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	tun, id := connectDevice(t, a, "SERJ")

	cancel, err := b.host.PrepareJob(remotedev.BridgeJob{JobID: "job-1", AttemptID: "att-1", IP: "127.0.0.1", Gateway: "127.0.0.1",
		NetNSPath: "/run/netns/att-1", Owner: "agent-w"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel("test done")

	bind := a.mgr.LeaseAttachBinder(jobCaller)
	bound, err := bind(context.Background(), remotedev.AttachBindRequest{RequestID: "req-1", Binding: jobAttachBinding(id), ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, ok := b.host.Get(bound.LeaseID)
	if !ok || spec.VMID != remotedev.JobBridgeKey("job-1") || spec.VMInstanceID != "att-1" || spec.DeviceNodeID != "a" {
		t.Fatalf("bridge on B: %+v %v", spec, ok)
	}
	rb, _, ok := a.mgr.RemoteBindOf(bound.LeaseID)
	if !ok || rb.JobID != "job-1" || rb.AttemptID != "att-1" || rb.VMID != "" {
		t.Fatalf("binding on A: %+v %v", rb, ok)
	}

	refused := func() bool {
		c, err := net.DialTimeout("tcp", bound.Endpoint, 2*time.Second)
		if err != nil {
			return true
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = c.Read(make([]byte, 1))
		return errors.Is(err, io.EOF)
	}
	if !refused() {
		t.Fatal("stream before commit and activation")
	}
	if !b.host.ActivateJob("job-1", "att-1") {
		t.Fatal("activate")
	}
	if !refused() {
		t.Fatal("stream before the commit")
	}
	if !b.host.MarkAttachCommitted(bound.LeaseID, bound.Generation) {
		t.Fatal("commit")
	}

	conn, err := net.DialTimeout("tcp", bound.Endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = tun.SetReadDeadline(time.Now().Add(5 * time.Second))
	var open map[string]any
	for open == nil || open["type"] != "stream_open" {
		if err := tun.ReadJSON(&open); err != nil {
			t.Fatal(err)
		}
	}
	sid := uint32(open["stream_id"].(float64))
	_ = tun.WriteJSON(map[string]any{"type": "stream_ready", "stream_id": sid})
	if _, err := conn.Write([]byte("host:version")); err != nil {
		t.Fatal(err)
	}
	for {
		typ, data, err := tun.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if typ == websocket.BinaryMessage {
			if binary.BigEndian.Uint32(data) != sid || string(data[4:]) != "host:version" {
				t.Fatalf("device got %q", data)
			}
			break
		}
	}

	// The attempt ends on B: A's lease ends too.
	b.host.EndJob("job-1", "att-1", "job ended")
	deadline := time.Now().Add(5 * time.Second)
	for a.mgr.LeaseActive(bound.LeaseID) {
		if time.Now().After(deadline) {
			t.Fatal("A kept the lease after the attempt ended")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A VM host that has not prepared the attempt (no per-attempt network
// isolation, or an older node) refuses the typed job target: A rolls the
// lease back and leaves the device free.
func TestCrossNodeJobAttemptAttachFailsClosedWithoutPreparedAttempt(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "SERK")
	bind := a.mgr.LeaseAttachBinder(jobCaller)
	if _, err := bind(context.Background(), remotedev.AttachBindRequest{RequestID: "req-1", Binding: jobAttachBinding(id), ExpiresAt: time.Now().Add(time.Minute)}); err == nil {
		t.Fatal("attach to an unprepared job attempt succeeded")
	}
	for _, d := range a.mgr.List() {
		if d.ID == id && d.Lease != nil {
			t.Fatalf("device still leased: %+v", d)
		}
	}
	// It is free: once B prepares the attempt, the attach goes through.
	cancel, err := b.host.PrepareJob(remotedev.BridgeJob{JobID: "job-1", AttemptID: "att-1", IP: "127.0.0.1", Gateway: "127.0.0.1", NetNSPath: "/n"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel("test done")
	if _, err := bind(context.Background(), remotedev.AttachBindRequest{RequestID: "req-2", Binding: jobAttachBinding(id), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("attach after prepare: %v", err)
	}
}

// attemptNet hands each attempt its own namespace path, as the CNI
// allocator does on a live node.
type attemptNet struct{ released map[string]int }

func (n *attemptNet) AllocateAttempt(_ context.Context, _, attemptID string) (string, string, string, func(), error) {
	return "127.0.0.1", "127.0.0.1", "/run/netns/" + remotedev.AttemptNetworkID(attemptID), func() { n.released[attemptID]++ }, nil
}

// Over the live preparer path: once A's device is bridged into the attempt
// on B, the attempt's steps must join its own namespace; a sibling job
// attempt on B prepared at the same time has no bridge and no namespace to
// join (it cannot reach the first attempt's bridge, which only the
// attempt's address is let through to), and the attempt's end releases its
// namespace once and drops A's lease.
func TestCrossNodeJobAttemptStepsJoinOnlyTheirOwnNamespace(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "SERN")

	net := &attemptNet{released: map[string]int{}}
	prep := &remotedev.LazyAttemptPreparer{}
	prep.Set(&remotedev.JobAttemptPreparer{Host: b.host, Network: net})
	_, end, err := prep.PrepareJobAttempt(context.Background(), "job-1", "att-1", "agent-w")
	if err != nil {
		t.Fatal(err)
	}
	_, endSibling, err := prep.PrepareJobAttempt(context.Background(), "job-2", "att-2", "agent-w")
	if err != nil {
		t.Fatal(err)
	}
	defer endSibling("test done")
	if ns := prep.AttemptNetNS("job-1", "att-1"); ns != "" {
		t.Fatalf("netns before any bridge = %q", ns)
	}

	bind := a.mgr.LeaseAttachBinder(jobCaller)
	bound, err := bind(context.Background(), remotedev.AttachBindRequest{RequestID: "req-ns", Binding: jobAttachBinding(id), ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if ns := prep.AttemptNetNS("job-1", "att-1"); ns != "/run/netns/"+remotedev.AttemptNetworkID("att-1") {
		t.Fatalf("attempt netns = %q", ns)
	}
	if ns := prep.AttemptNetNS("job-2", "att-2"); ns != "" {
		t.Fatalf("sibling netns = %q", ns)
	}
	if b.host.HasJobBridges("job-2", "att-2") || b.host.HasJobBridges("job-1", "att-other") {
		t.Fatal("bridge visible to another attempt")
	}

	end("job ended")
	end("job ended")
	if net.released["att-1"] != 1 {
		t.Fatalf("released = %v", net.released)
	}
	if ns := prep.AttemptNetNS("job-1", "att-1"); ns != "" {
		t.Fatalf("netns after end = %q", ns)
	}
	deadline := time.Now().Add(5 * time.Second)
	for a.mgr.LeaseActive(bound.LeaseID) {
		if time.Now().After(deadline) {
			t.Fatal("A kept the lease after the attempt ended")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
