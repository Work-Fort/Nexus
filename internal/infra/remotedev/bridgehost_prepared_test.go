// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func dialRefused(t *testing.T, src, ep string) bool {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
	c, err := d.Dial("tcp", ep)
	if err != nil {
		return true
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		return true
	}
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	return err != nil || string(buf) != "ping"
}

// A create-time bridge binds to a prepared (not yet running) VM run, but
// accepts no stream until both the device node's commit (never a PATCH) and
// the VM's activation; then traffic flows.
func TestBridgeHostPreparedVMCommitAndActivationGate(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vm := BridgeVM{ID: "vmp", InstanceID: "ip", IP: "127.0.0.4", Gateway: "127.0.0.1", Owner: "agent-w"}
	cancel, err := h.PrepareVM(vm, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel("test done")
	a.reserved["rdl_p"] = 1
	ctx := context.Background()
	spec := testSpec("rdl_p", 1, "vmp", "ip")
	ep, err := h.Create(ctx, spec, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := h.vmEndpoints("vmp", "ip"); len(got) != 0 {
		t.Fatal("endpoint published before the commit")
	}
	if !dialRefused(t, "127.0.0.4", ep) {
		t.Fatal("stream before commit and activation")
	}
	// PATCH extends, never commits a create-time bind
	if _, err := h.Update(ctx, "rdl_p", 1, "vmp", "ip", time.Now().Add(time.Minute), "node-a"); err != nil {
		t.Fatal(err)
	}
	if got := h.vmEndpoints("vmp", "ip"); len(got) != 0 {
		t.Fatal("a PATCH published a create-time bind")
	}
	if !h.MarkAttachCommitted("rdl_p", 1) {
		t.Fatal("commit not recorded")
	}
	// endpoints.json carries it before boot
	if got := h.vmEndpoints("vmp", "ip"); len(got) != 1 {
		t.Fatalf("endpoints before boot = %d, want 1", len(got))
	}
	if !dialRefused(t, "127.0.0.4", ep) {
		t.Fatal("stream before activation")
	}
	if a.opened.Load() != 0 {
		t.Fatal("peer stream opened before commit and activation")
	}
	vms.set(vm)
	if !h.ActivateVM("vmp", "ip") {
		t.Fatal("activate")
	}
	if dialRefused(t, "127.0.0.4", ep) {
		t.Fatal("no traffic after commit and activation")
	}
	if a.opened.Load() != 1 {
		t.Fatalf("streams = %d", a.opened.Load())
	}
}

// Activation alone, without the commit, opens nothing.
func TestBridgeHostPreparedVMActivationWithoutCommit(t *testing.T) {
	h, vms, _, a := newTestBridgeHost(t, "")
	vm := BridgeVM{ID: "vmq", InstanceID: "iq", IP: "127.0.0.5", Gateway: "127.0.0.1"}
	if _, err := h.PrepareVM(vm, time.Minute); err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_q"] = 1
	ep, err := h.Create(context.Background(), testSpec("rdl_q", 1, "vmq", "iq"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	vms.set(vm)
	h.ActivateVM("vmq", "iq")
	if !dialRefused(t, "127.0.0.5", ep) || a.opened.Load() != 0 {
		t.Fatal("stream without the device node's commit")
	}
}

// An expired or cancelled reservation (failed create or boot) tears its
// bridges down and tells the device node; a stale run never rebinds.
func TestBridgeHostPreparedVMExpiryAndCancel(t *testing.T) {
	h, _, fw, a := newTestBridgeHost(t, "")
	if _, err := h.PrepareVM(BridgeVM{ID: "vme", InstanceID: "ie", IP: "127.0.0.6", Gateway: "127.0.0.1"}, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_e"] = 1
	spec := testSpec("rdl_e", 1, "vme", "ie")
	if _, err := h.Create(context.Background(), spec, "node-a"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-a.ended:
		if !strings.HasPrefix(got, "rdl_e:") {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expired reservation not torn down")
	}
	if fw.count() != 0 {
		t.Fatal("firewall rule left after expiry")
	}
	spec2 := testSpec("rdl_e2", 2, "vme", "ie")
	a.reserved["rdl_e2"] = 2
	if _, err := h.Create(context.Background(), spec2, "node-a"); err == nil {
		t.Fatal("bound to an expired prepared run")
	}

	cancel, err := h.PrepareVM(BridgeVM{ID: "vmc", InstanceID: "ic", IP: "127.0.0.7", Gateway: "127.0.0.1"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_c"] = 3
	sc := testSpec("rdl_c", 3, "vmc", "ic")
	sc.DeviceID = "rdev_c"
	if _, err := h.Create(context.Background(), sc, "node-a"); err != nil {
		t.Fatal(err)
	}
	cancel("vm boot failed")
	select {
	case got := <-a.ended:
		if got != "rdl_c:vm boot failed" {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled reservation not torn down")
	}
	if _, _, ok := h.Get("rdl_c"); ok {
		t.Fatal("bridge survived the cancel")
	}
}

// After a lost /attach answer, only a confirm with committed=true commits the
// bridge bound on the prepared run; active without committed tears it down
// and tells the device node, and an unknown target finds nothing.
func TestBridgeHostRecoverAttachCommit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		committed bool
	}{{"committed", true}, {"active but not committed", false}} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _, a := newTestBridgeHost(t, "")
			h.opts.ConfirmCommitted = func(context.Context, BridgeSpec) (bool, error) { return tc.committed, nil }
			vm := BridgeVM{ID: "vmr", InstanceID: "ir", IP: "127.0.0.5", Gateway: "127.0.0.1", Owner: "agent-w"}
			cancel, err := h.PrepareVM(vm, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel("test done")
			a.reserved["rdl_r"] = 2
			if _, err := h.Create(context.Background(), testSpec("rdl_r", 2, "vmr", "ir"), "node-a"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := h.RecoverAttachCommit(context.Background(), "rdev_1", "vmr", "other-run"); err == nil {
				t.Fatal("recovered a bridge of another run")
			}
			lease, gen, err := h.RecoverAttachCommit(context.Background(), "rdev_1", "vmr", "ir")
			if tc.committed {
				if err != nil || lease != "rdl_r" || gen != 2 {
					t.Fatalf("recover = %q %d %v", lease, gen, err)
				}
				if got := h.vmEndpoints("vmr", "ir"); len(got) != 1 {
					t.Fatalf("endpoints after recovered commit = %d", len(got))
				}
				return
			}
			if err == nil {
				t.Fatal("active without committed recovered the lease")
			}
			if got := h.vmEndpoints("vmr", "ir"); len(got) != 0 {
				t.Fatal("uncommitted bridge published")
			}
			select {
			case got := <-a.ended:
				if !strings.HasPrefix(got, "rdl_r:") {
					t.Fatalf("ended = %q", got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("device node not told the uncommitted bridge ended")
			}
		})
	}
}

// PreparedVM returns only the exact, unexpired prepared VM run.
func TestBridgeHostPreparedVMLookup(t *testing.T) {
	h, err := NewBridgeHost(BridgeHostOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cancel, err := h.PrepareVMRun(domain.PreparedVMRun{VMID: "vm1", InstanceID: "i1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "o", CallerSubject: "svc"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if vm, ok := h.PreparedVM("vm1", "i1"); !ok || vm.CallerSubject != "svc" || vm.Owner != "o" {
		t.Fatalf("prepared lookup = %+v %v", vm, ok)
	}
	if _, ok := h.PreparedVM("vm1", "i2"); ok {
		t.Fatal("other instance matched")
	}
	if _, ok := h.PreparedVM("vm1", ""); ok {
		t.Fatal("empty instance matched")
	}
	cancel("done")
	if _, ok := h.PreparedVM("vm1", "i1"); ok {
		t.Fatal("cancelled run still prepared")
	}
}
