// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// prepareRun prepares VM run (vmID, inst) on n, created by callerSubject.
func prepareRun(t *testing.T, n *testNode, vmID, inst, callerSubject string, ttl time.Duration) func(string) {
	t.Helper()
	cancel, err := n.host.PrepareVMRun(domain.PreparedVMRun{VMID: vmID, InstanceID: inst, IP: "127.0.0.1", Gateway: "127.0.0.1",
		Owner: callerSubject, CallerSubject: callerSubject}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel("test done") })
	return cancel
}

// socketRefused reports whether a socket to endpoint is closed by the
// bridge without carrying anything.
func socketRefused(t *testing.T, endpoint string) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", endpoint, 2*time.Second)
	if err != nil {
		return true
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	return errors.Is(err, io.EOF) || err != nil && !isTimeout(err)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// The live regression: B creates a VM (prepared, not yet running, so
// ResolveLive misses it), asks A's /attach, and A calls back B's /bridges.
// B binds the bridge to its own prepared run for the creating caller, A
// commits the lease, and streams flow only after the commit and the run's
// activation.
func TestCreateTimeAttachBindsPreparedVMRun(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	tun, id := connectDevice(t, a, "SERPREP")
	owner := wireCreateTime(t, a, b, id, "SERPREP")
	prepareRun(t, b, "vm-c", "inst-c", owner, time.Minute)
	if _, err := b.vms.ResolveLive(context.Background(), "vm-c"); !errors.Is(err, remotedev.ErrBridgeVMNotFound) {
		t.Fatalf("prepared VM resolves live: %v", err)
	}

	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: owner, AuthMethod: "oidc"})
	res, err := b.mgr.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm-c", VMInstanceID: "inst-c", Principal: owner,
		BindIP: "127.0.0.1", ClientIP: "127.0.0.1", Selectors: adbSelector(owner, "SERPREP")})
	if err != nil {
		t.Fatalf("create-time attach to a prepared VM run: %v", err)
	}
	if !deviceLeased(a, id) || b.host.Active() != 1 {
		t.Fatal("no lease on A or no bridge on B")
	}
	relayed := b.relayedCallers()
	if len(relayed) == 0 || relayed[len(relayed)-1].GetOriginNodeId() != "b" || relayed[len(relayed)-1].GetSubject() != owner {
		t.Fatalf("bridge create caller on B: %v", relayed)
	}
	var endpoint, leaseID string
	for _, ep := range res {
		endpoint = ep
	}
	for _, d := range a.mgr.List() {
		if d.ID == id && d.Lease != nil {
			leaseID = d.Lease.LeaseID
		}
	}
	// Another caller cannot extend the prepared run's bridge.
	if code, body := peerCall(t, "a", b.srv.URL, http.MethodPatch, "/v1/peer/remote-devices/bridges/"+leaseID, &nexusv1.UpdateRemoteDevicePeerBridgeRequest{
		LeaseGeneration: 1, VmId: "vm-c", VmInstanceId: "inst-c",
		Caller: &nexusv1.PeerCallerIdentity{Subject: "oidc:other", AuthMethod: "oidc", OriginNodeId: "b"}}); code != http.StatusForbidden {
		t.Fatalf("extension by another caller = %d %s, want 403", code, body)
	}
	if len(res) != 1 || endpoint == "" {
		t.Fatalf("attach result: %+v", res)
	}

	// Committed but not activated: no stream.
	if !socketRefused(t, endpoint) {
		t.Fatal("stream carried before the VM run was activated")
	}
	if !b.host.ActivateVMRun("vm-c", "inst-c") {
		t.Fatal("activate the prepared run")
	}
	b.vms.mu.Lock()
	b.vms.vms["vm-c"] = remotedev.BridgeVM{ID: "vm-c", InstanceID: "inst-c", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: owner}
	b.vms.mu.Unlock()

	conn, err := net.DialTimeout("tcp", endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = tun.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var m map[string]any
		if err := tun.ReadJSON(&m); err != nil {
			t.Fatalf("no stream opened after commit and activation: %v", err)
		}
		if m["type"] == "stream_open" {
			break
		}
	}
}

// bridgeReq is A's bridge create for B's (vmID, inst) relaying caller.
func bridgeReq(id, vmID, inst, origin, subject string) *nexusv1.CreateRemoteDevicePeerBridgeRequest {
	return &nexusv1.CreateRemoteDevicePeerBridgeRequest{DeviceNodeId: "a", LeaseId: "lease-" + inst + "-" + subject, LeaseGeneration: 1,
		DeviceId: id, BridgeToken: "tok", VmId: vmID, VmInstanceId: inst, DeviceKind: "adb",
		Caller: &nexusv1.PeerCallerIdentity{Subject: subject, AuthMethod: "oidc", OriginNodeId: origin}}
}

// A prepared VM run is bound only for the create-time attach its own node
// originated, for the creating caller, at its exact unexpired instance.
func TestPeerBridgeCreateRefusesForeignPreparedVMRun(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	b := nodes["b"]
	prepareRun(t, b, "vm-p", "inst-p", "oidc:flow", time.Minute)
	prepareRun(t, b, "vm-x", "inst-x", "oidc:flow", 50*time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	cases := []struct {
		name             string
		vm, inst, origin string
		subject          string
		want             int
	}{
		{"hot-lend from another node", "vm-p", "inst-p", "a", "oidc:flow", http.StatusNotFound},
		{"another caller", "vm-p", "inst-p", "b", "oidc:other", http.StatusForbidden},
		{"wrong instance", "vm-p", "inst-old", "b", "oidc:flow", http.StatusNotFound},
		{"expired reservation", "vm-x", "inst-x", "b", "oidc:flow", http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := peerCall(t, "a", b.srv.URL, http.MethodPost, "/v1/peer/remote-devices/bridges", bridgeReq("dev-1", c.vm, c.inst, c.origin, c.subject))
			if code != c.want {
				t.Fatalf("bridge create = %d %s, want %d", code, body, c.want)
			}
			if b.host.Active() != 0 {
				t.Fatal("bridge bound to a refused prepared run")
			}
		})
	}
}

// Without a prepared run, B's bridge refuses the VM; A rolls the lease back
// and B reports the device node's refusal as unavailable with its code,
// never as "no matching remote device".
func TestCreateTimeAttachUnpreparedVMReportsPeerRefusal(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "SERNOPREP")
	owner := wireCreateTime(t, a, b, id, "SERNOPREP")
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: owner, AuthMethod: "oidc"})
	_, err := b.mgr.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm-u", VMInstanceID: "inst-u", Principal: owner,
		BindIP: "127.0.0.1", ClientIP: "127.0.0.1", Selectors: adbSelector(owner, "SERNOPREP")})
	if !errors.Is(err, domain.ErrUnavailable) || errors.Is(err, domain.ErrNotFound) || !strings.Contains(err.Error(), "VM_NOT_FOUND") {
		t.Fatalf("attach to an unprepared VM: %v", err)
	}
	if deviceLeased(a, id) || b.host.Active() != 0 {
		t.Fatal("lease or bridge left after the refusal")
	}
}
