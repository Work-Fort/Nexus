// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

type standingAuthz struct{}

func (standingAuthz) CheckDeviceUse(_ context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	return r.Principal == "scope-dev" && !r.OwnerLend, "stub", nil
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// With peer authentication on, B's running VMs get A's device through the
// real peer routes though nobody called B: the VMs' runs_as identity has no
// access of its own to them, and B's own request stands in for a caller.
// Both see the device, and A gives it to one connection at a time.
func TestStandingGrantAttachAcrossAuthenticatedNodes(t *testing.T) {
	nodes := newTestClusterWith(t, clusterOpts{authz: standingAuthz{}}, "a", "b")
	a, b := nodes["a"], nodes["b"]
	tun, id := connectDevice(t, a, "STANDING")
	var maxOpen atomic.Int32
	go echoDevice(tun, &maxOpen)
	wireCreateTime(t, a, b, id, "STANDING")
	b.host.OnBridgeEnded(b.mgr.CrossLeaseEnded)

	at := time.UnixMilli(1_000_000).UTC()
	w := remotedev.NewEndpointWriter(t.TempDir(), nil)
	b.mgr.SetEndpointWriter(w)
	b.host.SetEndpointWriter(w)
	t.Cleanup(b.mgr.Close)
	var vms []*domain.VM
	b.vms.mu.Lock()
	b.vms.deny["scope-dev"] = true
	for _, vm := range []string{"vm-1", "vm-2"} {
		inst := remotedev.VMInstanceID(vm, at)
		if _, err := w.Prepare(vm, inst); err != nil {
			t.Fatal(err)
		}
		b.vms.vms[vm] = remotedev.BridgeVM{ID: vm, InstanceID: inst, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "scope-dev"}
		vms = append(vms, &domain.VM{ID: vm, State: domain.VMStateRunning, StartedAt: &at, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "scope-dev"})
	}
	b.vms.mu.Unlock()
	b.mgr.StartStandingGrants(func(context.Context) ([]*domain.VM, error) { return vms, nil })

	endpoint := func(vm string) string { return b.mgr.EnvForVM(vm)["NEXUS_DEVICE_ADB"] }
	waitUntil(t, "both attaches", func() bool { return b.host.Active() == 2 && endpoint("vm-1") != "" && endpoint("vm-2") != "" })
	if deviceLeased(a, id) {
		t.Fatal("advertising alone holds the device")
	}
	dial := func(vm string) net.Conn {
		c, err := net.DialTimeout("tcp", endpoint(vm), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(vm)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	read := func(c net.Conn, want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v; want %q", buf, err, want)
		}
	}
	c1 := dial("vm-1")
	read(c1, "vm-1")
	d, _ := a.mgr.Get(id)
	if l := d.Lease; l == nil || !l.UntilRevoked || l.ExpiresAt != nil || l.Lessee != "scope-dev" || l.VMID != "vm-1" {
		t.Fatalf("A's lease = %+v", d.Lease)
	}
	c2 := dial("vm-2")
	_ = c2.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := c2.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("vm-2 did not wait: %d %v", n, err)
	}

	// The holder stops: its bridge goes, the other VM has its turn.
	b.mgr.ReleaseVM(context.Background(), "vm-1")
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	read(c2, "vm-2")
	if d, _ := a.mgr.Get(id); d.Lease == nil || d.Lease.VMID != "vm-2" {
		t.Fatalf("A's lease = %+v", d.Lease)
	}
	b.mgr.ReleaseVM(context.Background(), "vm-2")
	waitUntil(t, "A's lease to end", func() bool { return !deviceLeased(a, id) })
	if b.host.Active() != 0 {
		t.Fatal("bridge left after ReleaseVM")
	}
	if n := maxOpen.Load(); n != 1 {
		t.Fatalf("%d streams at once", n)
	}
}

// echoDevice accepts every stream of ws and echoes its data; maxOpen is the
// largest number of streams open at once.
func echoDevice(ws *websocket.Conn, maxOpen *atomic.Int32) {
	open := map[float64]bool{}
	for {
		typ, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if typ == websocket.BinaryMessage {
			_ = ws.WriteMessage(typ, data)
			continue
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		sid, _ := m["stream_id"].(float64)
		switch m["type"] {
		case "stream_open":
			open[sid] = true
			maxOpen.Store(max(maxOpen.Load(), int32(len(open))))
			_ = ws.WriteJSON(map[string]any{"type": "stream_ready", "stream_id": uint32(sid)})
		case "stream_close":
			delete(open, sid)
		}
	}
}

func standingCaller(subject, origin string) *nexusv1.PeerCallerIdentity {
	return &nexusv1.PeerCallerIdentity{Subject: subject, AuthMethod: "standing_grant", OriginNodeId: origin}
}

// The standing-grant caller opens nothing else: not for another identity, a
// deadline, an unauthorized one or another node, not on a device node
// without an authorizer, and no bridge the VM host is not asking for.
func TestStandingGrantCallerRefusals(t *testing.T) {
	attach := func() *nexusv1.PeerAttachRemoteDeviceRequest {
		return &nexusv1.PeerAttachRemoteDeviceRequest{Caller: standingCaller("scope-dev", "b"), WorkerPrincipal: "scope-dev",
			ExpectedOwner: "oidc:carol", ExpectedKind: "adb", TargetNodeId: "b", RequestId: "auto_1", UntilRevoked: true,
			Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Vm{Vm: &nexusv1.PeerAttachVMTarget{VmId: "vm-b", VmInstanceId: "inst-b"}}}}
	}
	for _, c := range []struct {
		name  string
		authz domain.RemoteDeviceAuthzChecker
		edit  func(*nexusv1.PeerAttachRemoteDeviceRequest)
		want  int
	}{
		{"for another identity", standingAuthz{}, func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Caller.Subject = "other" }, http.StatusForbidden},
		{"with a deadline", standingAuthz{}, func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.UntilRevoked, r.TtlSec = false, 60 }, http.StatusForbidden},
		{"without a grant", standingAuthz{}, func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Caller.Subject, r.WorkerPrincipal = "other", "other" }, http.StatusForbidden},
		{"from a third node", standingAuthz{}, func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Caller.OriginNodeId, r.TargetNodeId = "c", "c" }, http.StatusForbidden},
		{"no authorizer", nil, func(*nexusv1.PeerAttachRemoteDeviceRequest) {}, http.StatusServiceUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newTestClusterWith(t, clusterOpts{authz: c.authz}, "a", "b")["a"]
			_, id := connectDevice(t, a, "REFUSE")
			d, _ := a.mgr.Get(id)
			req := attach()
			req.ExpectedOwner = d.Owner
			c.edit(req)
			if code, body := peerCall(t, "b", a.srv.URL, http.MethodPost, "/v1/peer/remote-devices/"+id+"/attach", req); code != c.want {
				t.Fatalf("attach = %d %s, want %d", code, body, c.want)
			}
			if deviceLeased(a, id) {
				t.Fatal("device leased")
			}
		})
	}
	t.Run("unexpected bridge", func(t *testing.T) {
		b := newTestCluster(t, "a", "b")["b"]
		b.vms.mu.Lock()
		b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-b", IP: "127.0.0.1", Gateway: "127.0.0.1"}
		b.vms.mu.Unlock()
		done := b.host.ExpectStandingAttach(remotedev.StandingAttach{DeviceNodeID: "a", DeviceID: "dev-1", VMID: "vm-b", VMInstanceID: "inst-b", Principal: "scope-dev"})
		defer done()
		for _, m := range []struct{ device, subject, origin string }{{"dev-2", "scope-dev", "b"}, {"dev-1", "other", "b"}, {"dev-1", "scope-dev", "a"}} {
			req := bridgeReq(m.device, "vm-b", "inst-b", m.origin, m.subject)
			req.Caller.AuthMethod = "standing_grant"
			if code, body := peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", req); code != http.StatusForbidden {
				t.Fatalf("bridge create %+v = %d %s, want 403", m, code, body)
			}
		}
		if code, body := peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/resolve-vm",
			&nexusv1.ResolveRemoteDevicePeerVmRequest{Caller: standingCaller("scope-dev", "b"), VmRef: "vm-b", DeviceNodeId: "a"}); code != http.StatusForbidden {
			t.Fatalf("resolve-vm = %d %s, want 403", code, body)
		}
	})
}
