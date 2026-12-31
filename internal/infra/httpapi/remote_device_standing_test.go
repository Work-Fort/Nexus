// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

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

// With peer authentication on, B's running VM gets A's device through the
// real peer routes though nobody called B: the VM's runs_as identity has no
// access of its own to the VM, and B's own request stands in for a caller.
func TestStandingGrantAttachAcrossAuthenticatedNodes(t *testing.T) {
	nodes := newTestClusterWith(t, clusterOpts{authz: standingAuthz{}}, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "STANDING")
	wireCreateTime(t, a, b, id, "STANDING")
	b.host.OnBridgeEnded(b.mgr.CrossLeaseEnded)

	at := time.UnixMilli(1_000_000).UTC()
	inst := remotedev.VMInstanceID("vm-b", at)
	w := remotedev.NewEndpointWriter(t.TempDir(), nil)
	b.mgr.SetEndpointWriter(w)
	b.host.SetEndpointWriter(w)
	if _, err := w.Prepare("vm-b", inst); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.mgr.Close(); w.Remove("vm-b") })
	b.vms.mu.Lock()
	b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: inst, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "scope-dev"}
	b.vms.deny["scope-dev"] = true
	b.vms.mu.Unlock()
	b.mgr.StartStandingGrants(func(context.Context) ([]*domain.VM, error) {
		return []*domain.VM{{ID: "vm-b", State: domain.VMStateRunning, StartedAt: &at, IP: "127.0.0.1", Gateway: "127.0.0.1", RunsAs: "scope-dev"}}, nil
	})

	waitUntil(t, "the attach", func() bool { return deviceLeased(a, id) && b.host.Active() == 1 && len(b.mgr.EnvForVM("vm-b")) == 1 })
	d, _ := a.mgr.Get(id)
	if l := d.Lease; l == nil || !l.UntilRevoked || l.ExpiresAt != nil || l.Lessee != "scope-dev" || l.VMID != "vm-b" {
		t.Fatalf("A's lease = %+v", d.Lease)
	}
	if spec, _, ok := b.host.Get(d.Lease.LeaseID); !ok || !spec.UntilRevoked {
		t.Fatalf("B's bridge = %+v %v", spec, ok)
	}

	b.mgr.ReleaseVM(context.Background(), "vm-b")
	waitUntil(t, "A's lease to end", func() bool { return !deviceLeased(a, id) })
	if b.host.Active() != 0 {
		t.Fatal("bridge left after ReleaseVM")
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
