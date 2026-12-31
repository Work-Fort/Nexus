// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// gatewayNetwork hands every VM a fixed IP behind a CNI gateway.
type gatewayNetwork struct {
	cni.NoopNetwork
	torn []string
}

func (n *gatewayNetwork) Setup(context.Context, string, ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	return &domain.NetworkInfo{IP: "10.88.0.5", Gateway: "10.88.0.1"}, nil
}

func (n *gatewayNetwork) Teardown(_ context.Context, id string) error {
	n.torn = append(n.torn, id)
	return nil
}

// fakeRemoteDevices records attach and release calls.
type fakeRemoteDevices struct {
	mu        sync.Mutex
	attachErr error
	attached  []domain.RemoteDeviceAttachRequest
	env       map[string]map[string]string // by VM id
	released  []string
}

func newFakeRemoteDevices() *fakeRemoteDevices {
	return &fakeRemoteDevices{env: map[string]map[string]string{}}
}

func (f *fakeRemoteDevices) Attach(_ context.Context, req domain.RemoteDeviceAttachRequest) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attached = append(f.attached, req)
	if f.attachErr != nil {
		return nil, f.attachErr
	}
	env := map[string]string{"NEXUS_DEVICE_ADB": req.BindIP + ":40000"}
	f.env[req.VMID] = env
	return env, nil
}

func (f *fakeRemoteDevices) ReleaseVM(_ context.Context, vmID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = append(f.released, vmID)
	delete(f.env, vmID)
}

func (f *fakeRemoteDevices) ReleaseJob(context.Context, string) {}

func (f *fakeRemoteDevices) EnvForVM(vmID string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.env[vmID]
}

func (f *fakeRemoteDevices) EnvForJob(string) map[string]string { return nil }

func (f *fakeRemoteDevices) releasedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.released...)
}

func remoteDeviceParams() domain.CreateVMParams {
	return domain.CreateVMParams{
		Name: "phone-vm", Image: "alpine:latest", Runtime: "io.containerd.runc.v2",
		Env:           map[string]string{"A": "1"},
		Principal:     "agent-7",
		RemoteDevices: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}},
	}
}

func TestCreateVMLeasesRemoteDevicesAndInjectsEnv(t *testing.T) {
	store, rt, rd := newMockStore(), newMockRuntime(), newFakeRemoteDevices()
	svc := app.NewVMService(store, rt, &gatewayNetwork{}, app.WithRemoteDevices(rd))
	ctx := context.Background()

	vm, err := svc.CreateVM(ctx, remoteDeviceParams())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(rd.attached) != 1 {
		t.Fatalf("attach calls = %d", len(rd.attached))
	}
	req := rd.attached[0]
	if req.VMID != vm.ID || req.Principal != "agent-7" || req.BindIP != "10.88.0.1" || req.ClientIP != "10.88.0.5" ||
		len(req.Selectors) != 1 || req.Selectors[0].Owner != "alice" {
		t.Fatalf("attach request = %+v", req)
	}
	if !slices.Contains(rt.lastCreateEnv, "NEXUS_DEVICE_ADB=10.88.0.1:40000") || !slices.Contains(rt.lastCreateEnv, "A=1") {
		t.Fatalf("create env = %v", rt.lastCreateEnv)
	}
	// The lease env is never stored with the VM.
	stored, _ := store.Get(ctx, vm.ID)
	if _, ok := stored.Env["NEXUS_DEVICE_ADB"]; ok {
		t.Fatalf("lease env persisted: %v", stored.Env)
	}

	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !slices.Contains(rt.lastStartEnv, "NEXUS_DEVICE_ADB=10.88.0.1:40000") {
		t.Fatalf("start env = %v", rt.lastStartEnv)
	}

	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := rd.releasedIDs(); !slices.Contains(got, vm.ID) {
		t.Fatalf("stop did not release: %v", got)
	}
	// Started again, the VM no longer carries the released lease.
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if slices.ContainsFunc(rt.lastStartEnv, func(s string) bool { return len(s) > 16 && s[:16] == "NEXUS_DEVICE_ADB" }) {
		t.Fatalf("released lease env still injected: %v", rt.lastStartEnv)
	}
}

func TestDeleteVMReleasesRemoteDevices(t *testing.T) {
	rd := newFakeRemoteDevices()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
	vm, err := svc.CreateVM(context.Background(), remoteDeviceParams())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := rd.releasedIDs(); !slices.Contains(got, vm.ID) {
		t.Fatalf("delete did not release: %v", got)
	}
}

func TestCreateVMRemoteDeviceFailureRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"not found", domain.ErrRemoteDeviceNotFound},
		{"leased", domain.ErrRemoteDeviceLeased},
		{"denied", &domain.RemoteDeviceDeniedError{Reason: "no"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, rt, rd, net := newMockStore(), newMockRuntime(), newFakeRemoteDevices(), &gatewayNetwork{}
			rd.attachErr = tc.err
			svc := app.NewVMService(store, rt, net, app.WithRemoteDevices(rd))
			_, err := svc.CreateVM(context.Background(), remoteDeviceParams())
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if len(rt.opOrder) != 0 {
				t.Fatalf("container created despite the lease failure: %v", rt.opOrder)
			}
			if len(net.torn) != 1 {
				t.Fatalf("network not torn down: %v", net.torn)
			}
			if vms, _ := store.List(context.Background(), domain.VMFilter{}); len(vms) != 0 {
				t.Fatalf("vm stored: %v", vms)
			}
		})
	}
}

func TestCreateVMRuntimeFailureReleasesRemoteDevices(t *testing.T) {
	rt, rd := newMockRuntime(), newFakeRemoteDevices()
	rt.createErr = errors.New("image pull failed")
	svc := app.NewVMService(newMockStore(), rt, &gatewayNetwork{}, app.WithRemoteDevices(rd))
	if _, err := svc.CreateVM(context.Background(), remoteDeviceParams()); err == nil {
		t.Fatal("create succeeded")
	}
	if len(rd.attached) != 1 || len(rd.releasedIDs()) != 1 || rd.releasedIDs()[0] != rd.attached[0].VMID {
		t.Fatalf("attached %v released %v", rd.attached, rd.releasedIDs())
	}
}

func TestCreateVMRemoteDevicesNeedTheBridge(t *testing.T) {
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{})
	if _, err := svc.CreateVM(context.Background(), remoteDeviceParams()); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v", err)
	}
	rd := newFakeRemoteDevices()
	svc = app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
	p := remoteDeviceParams()
	p.RemoteDevices = []domain.RemoteDeviceSelector{{Kind: "Bad Kind"}}
	if _, err := svc.CreateVM(context.Background(), p); !errors.Is(err, domain.ErrValidation) || len(rd.attached) != 0 {
		t.Fatalf("err = %v, attached %v", err, rd.attached)
	}
}

// newRemoteDeviceCrashEnv is a crash env whose service leases remote devices.
func newRemoteDeviceCrashEnv(t *testing.T) (*crashEnv, *fakeRemoteDevices) {
	t.Helper()
	rd := newFakeRemoteDevices()
	e := newCrashEnvWith(t, &gatewayNetwork{}, func(*app.VMServiceConfig) {}, app.WithRemoteDevices(rd))
	return e, rd
}

func TestCrashedVMReleasesRemoteDevices(t *testing.T) {
	for _, policy := range []domain.RestartPolicy{domain.RestartPolicyNone, domain.RestartPolicyAlways} {
		t.Run(string(policy), func(t *testing.T) {
			e, rd := newRemoteDeviceCrashEnv(t)
			p := remoteDeviceParams()
			p.RestartPolicy = policy
			id := e.run(p)
			if got := rd.releasedIDs(); slices.Contains(got, id) {
				t.Fatalf("released before the exit: %v", got)
			}
			e.crash(id)
			if got := rd.releasedIDs(); !slices.Contains(got, id) {
				t.Fatalf("exit did not release the lease: %v", got)
			}
			if rd.EnvForVM(id) != nil {
				t.Fatalf("lease env kept after the exit: %v", rd.EnvForVM(id))
			}
		})
	}
}

func TestRestoreReleasesRemoteDevicesOfStoppedVM(t *testing.T) {
	store, rd := newMockStore(), newFakeRemoteDevices()
	net := &mockNetworkForRestart{setupResult: &domain.NetworkInfo{IP: "172.16.0.50", Gateway: "172.16.0.1"}}
	svc := app.NewVMService(store, &mockRuntimeForRestart{}, net, app.WithRemoteDevices(rd))
	ctx := context.Background()
	store.Create(ctx, &domain.VM{ //nolint:errcheck
		ID: "vm-rd", Name: "phone", State: domain.VMStateRunning,
		IP: "172.16.0.10", Gateway: "172.16.0.1", RestartPolicy: domain.RestartPolicyNone,
	})
	svc.RestoreVMs(ctx)
	if got := rd.releasedIDs(); !slices.Contains(got, "vm-rd") {
		t.Fatalf("restore did not release the stopped vm's leases: %v", got)
	}
}

// A caller authenticated with a client certificate who names no principal is
// the principal itself, so the authorizer never checks this daemon's identity.
func TestCreateVMRemoteDevicesDefaultsPrincipalToCaller(t *testing.T) {
	for _, tc := range []struct {
		name     string
		p        *auth.Principal
		explicit string
		want     string
	}{
		{"mtls", &auth.Principal{Subject: "agent-mtls", AuthMethod: "mtls"}, "", "agent-mtls"},
		{"mtls explicit principal", &auth.Principal{Subject: "agent-mtls", AuthMethod: "mtls"}, "agent-7", "agent-7"},
		{"loopback", &auth.Principal{Subject: "loopback", AuthMethod: "loopback"}, "", ""},
		{"peer token", &auth.Principal{Subject: "peer:10.0.0.2", AuthMethod: "peer_token"}, "", ""},
		{"no auth", nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd := newFakeRemoteDevices()
			svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
			ctx := context.Background()
			if tc.p != nil {
				ctx = auth.WithPrincipal(ctx, *tc.p)
			}
			p := remoteDeviceParams()
			p.Principal = tc.explicit
			if _, err := svc.CreateVM(ctx, p); err != nil {
				t.Fatalf("create: %v", err)
			}
			if len(rd.attached) != 1 || rd.attached[0].Principal != tc.want {
				t.Fatalf("attach = %+v, want principal %q", rd.attached, tc.want)
			}
		})
	}
}

const actForPolicy = `{
	"nexus": [
		{"principals": ["agent-a"], "capabilities": ["vm:launch"]},
		{"principals": ["service-flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},
		{"principals": ["personal"], "capabilities": ["vm:launch", "device:use"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
	],
}`

// Naming another identity as a VM's principal needs device:delegate or node:admin
// (personal device:use rights never let a caller act for a different worker);
// vm:launch alone may name only nobody or itself, with or without remote devices.
func TestCreateVMPrincipalNeedsDeviceUse(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(actForPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, caller, principal string
		devices, allowed        bool
	}{
		{"launch other with devices", "agent-a", "agent-b", true, false},
		{"launch other without devices", "agent-a", "agent-b", false, false},
		{"launch self", "agent-a", "agent-a", true, true},
		{"launch empty", "agent-a", "", true, true},
		{"device:delegate other", "service-flow", "agent-b", true, true},
		{"personal device:use other refused", "personal", "agent-b", true, false},
		{"personal device:use self", "personal", "personal", true, true},
		{"node:admin other", "admin", "agent-b", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd := newFakeRemoteDevices()
			svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
			svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
			ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: tc.caller, AuthMethod: "apikey"})
			p := remoteDeviceParams()
			p.Principal = tc.principal
			if !tc.devices {
				p.RemoteDevices = nil
			}
			_, err := svc.CreateVM(ctx, p)
			if tc.allowed {
				if err != nil {
					t.Fatalf("create refused: %v", err)
				}
				return
			}
			if !errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("create err = %v, want ErrForbidden", err)
			}
			if len(rd.attached) != 0 {
				t.Fatalf("leased despite refusal: %+v", rd.attached)
			}
		})
	}
}

// fakeRunPreparer records prepared and activated VM runs.
type fakeRunPreparer struct {
	mu        sync.Mutex
	prepared  []domain.PreparedVMRun
	activated []string
	cancelled []string
}

func (p *fakeRunPreparer) PrepareVMRun(run domain.PreparedVMRun, _ time.Duration) (func(string), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prepared = append(p.prepared, run)
	return func(reason string) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.cancelled = append(p.cancelled, run.InstanceID+":"+reason)
	}, nil
}

func (p *fakeRunPreparer) ActivateVMRun(vmID, instanceID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.activated = append(p.activated, vmID+"/"+instanceID)
	return true
}

// CreateVM prepares the VM's first run before the attach and binds the
// attach to that exact run; StartVM boots the same run and activates it.
func TestCreateVMBindsRemoteDevicesToPreparedFirstRun(t *testing.T) {
	store, rt, rd, prep := newMockStore(), newMockRuntime(), newFakeRemoteDevices(), &fakeRunPreparer{}
	svc := app.NewVMService(store, rt, &gatewayNetwork{}, app.WithRemoteDevices(rd))
	svc.SetRemoteDeviceRunPreparer(prep)
	ctx := context.Background()
	vm, err := svc.CreateVM(ctx, remoteDeviceParams())
	if err != nil {
		t.Fatal(err)
	}
	if len(prep.prepared) != 1 || len(rd.attached) != 1 {
		t.Fatalf("prepared %v attached %v", prep.prepared, rd.attached)
	}
	run, req := prep.prepared[0], rd.attached[0]
	if run.VMID != vm.ID || run.InstanceID == "" || req.VMInstanceID != run.InstanceID || run.IP != "10.88.0.5" || run.Gateway != "10.88.0.1" {
		t.Fatalf("run %+v attach %+v", run, req)
	}
	if len(prep.activated) != 0 {
		t.Fatal("activated before boot")
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	stored, _ := store.Get(ctx, vm.ID)
	if stored.StartedAt == nil || domain.VMRunInstanceID(vm.ID, *stored.StartedAt) != run.InstanceID {
		t.Fatalf("booted run %v is not the prepared run %s", stored.StartedAt, run.InstanceID)
	}
	if len(prep.activated) != 1 || prep.activated[0] != vm.ID+"/"+run.InstanceID || len(prep.cancelled) != 0 {
		t.Fatalf("activated %v cancelled %v", prep.activated, prep.cancelled)
	}
	// A later run is a new instance, never re-activated.
	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if len(prep.activated) != 1 {
		t.Fatalf("second run activated: %v", prep.activated)
	}
}

// A failed create-time attach or create drops the prepared run.
func TestCreateVMFailureCancelsPreparedRun(t *testing.T) {
	t.Run("attach", func(t *testing.T) {
		rd, prep := newFakeRemoteDevices(), &fakeRunPreparer{}
		rd.attachErr = domain.ErrRemoteDeviceLeased
		svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
		svc.SetRemoteDeviceRunPreparer(prep)
		if _, err := svc.CreateVM(context.Background(), remoteDeviceParams()); err == nil {
			t.Fatal("create succeeded")
		}
		if len(prep.prepared) != 1 || len(prep.cancelled) != 1 {
			t.Fatalf("prepared %v cancelled %v", prep.prepared, prep.cancelled)
		}
	})
	t.Run("runtime create", func(t *testing.T) {
		rt, rd, prep := newMockRuntime(), newFakeRemoteDevices(), &fakeRunPreparer{}
		rt.createErr = errors.New("image pull failed")
		svc := app.NewVMService(newMockStore(), rt, &gatewayNetwork{}, app.WithRemoteDevices(rd))
		svc.SetRemoteDeviceRunPreparer(prep)
		if _, err := svc.CreateVM(context.Background(), remoteDeviceParams()); err == nil {
			t.Fatal("create succeeded")
		}
		if len(prep.cancelled) != 1 || len(rd.releasedIDs()) != 1 {
			t.Fatalf("cancelled %v released %v", prep.cancelled, rd.releasedIDs())
		}
	})
}

// A failed first boot cancels the prepared run and ends its leases.
func TestStartVMBootFailureCancelsPreparedRun(t *testing.T) {
	rt, rd, prep := newMockRuntime(), newFakeRemoteDevices(), &fakeRunPreparer{}
	svc := app.NewVMService(newMockStore(), rt, &gatewayNetwork{}, app.WithRemoteDevices(rd))
	svc.SetRemoteDeviceRunPreparer(prep)
	vm, err := svc.CreateVM(context.Background(), remoteDeviceParams())
	if err != nil {
		t.Fatal(err)
	}
	rt.startErr = errors.New("boot failed")
	if err := svc.StartVM(context.Background(), vm.ID); err == nil {
		t.Fatal("start succeeded")
	}
	if len(prep.activated) != 0 || len(prep.cancelled) != 1 || !slices.Contains(rd.releasedIDs(), vm.ID) {
		t.Fatalf("activated %v cancelled %v released %v", prep.activated, prep.cancelled, rd.releasedIDs())
	}
}

// The prepared first run records the authenticated caller that created the
// VM, so only that caller's create-time attach may bind it; a create
// without a named caller records none.
func TestCreateVMPreparedRunRecordsCaller(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"no caller", context.Background(), ""},
		{"mtls caller", auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-mtls", AuthMethod: "mtls"}), "agent-mtls"},
		{"loopback", auth.WithPrincipal(context.Background(), auth.Principal{Subject: "local", AuthMethod: "loopback"}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd, prep := newFakeRemoteDevices(), &fakeRunPreparer{}
			svc := app.NewVMService(newMockStore(), newMockRuntime(), &gatewayNetwork{}, app.WithRemoteDevices(rd))
			svc.SetRemoteDeviceRunPreparer(prep)
			p := remoteDeviceParams()
			p.Principal = ""
			if _, err := svc.CreateVM(tc.ctx, p); err != nil {
				t.Fatal(err)
			}
			if len(prep.prepared) != 1 || prep.prepared[0].CallerSubject != tc.want {
				t.Fatalf("prepared %+v, want caller %q", prep.prepared, tc.want)
			}
		})
	}
}

// Every way a VM becomes running tells the hook, so its standing grants are
// honored: an explicit start, a restart after a crash and a boot start.
func TestVMRunningHook(t *testing.T) {
	e, _ := newRemoteDeviceCrashEnv(t)
	var calls atomic.Int32
	e.svc.SetVMRunningHook(func() { calls.Add(1) })
	p := remoteDeviceParams()
	p.RestartPolicy = domain.RestartPolicyAlways
	id := e.run(p)
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d calls after the start, want 1", n)
	}
	e.crash(id)
	e.clock.advance(5 * time.Second)
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d calls after the restart, want 2", n)
	}

	store := newMockStore()
	net := &mockNetworkForRestart{setupResult: &domain.NetworkInfo{IP: "172.16.0.50", Gateway: "172.16.0.1"}}
	svc := app.NewVMService(store, &mockRuntimeForRestart{}, net)
	calls.Store(0)
	svc.SetVMRunningHook(func() { calls.Add(1) })
	store.Create(context.Background(), &domain.VM{ //nolint:errcheck
		ID: "vm-boot", Name: "boot", State: domain.VMStateStopped, IP: "172.16.0.10", Gateway: "172.16.0.1", RestartPolicy: domain.RestartPolicyOnBoot,
	})
	svc.RestoreVMs(context.Background())
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d calls after the boot start, want 1", n)
	}
}
