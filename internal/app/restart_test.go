// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// --- mock network for restart tests ---

type mockNetworkForRestart struct {
	mu               sync.Mutex
	configChanged    bool
	teardownCalls    []string // VM IDs
	setupCalls       []string // VM IDs
	forwardedBridges []string
	setupPreferredIP map[string]string // VM ID → requested preferred IP
	setupConfigs     map[string]domain.SetupConfig
	saveHashCalled   bool
	resetCalled      bool
	setupResult      *domain.NetworkInfo
	setupErr         error
}

func (m *mockNetworkForRestart) Setup(_ context.Context, id string, opts ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setupCalls = append(m.setupCalls, id)
	var cfg domain.SetupConfig
	for _, o := range opts {
		o(&cfg)
	}
	if m.setupConfigs == nil {
		m.setupConfigs = make(map[string]domain.SetupConfig)
	}
	m.setupConfigs[id] = cfg
	if cfg.PreferredIP != "" {
		if m.setupPreferredIP == nil {
			m.setupPreferredIP = make(map[string]string)
		}
		m.setupPreferredIP[id] = cfg.PreferredIP
	}
	if m.setupErr != nil {
		return nil, m.setupErr
	}
	return m.setupResult, nil
}

func (m *mockNetworkForRestart) Teardown(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownCalls = append(m.teardownCalls, id)
	return nil
}

func (m *mockNetworkForRestart) DeleteBridge(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockNetworkForRestart) ResetNetwork(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetCalled = true
	return nil
}

func (m *mockNetworkForRestart) EnsureForwarding(_ context.Context, bridgeName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forwardedBridges = append(m.forwardedBridges, bridgeName)
	return nil
}

func (m *mockNetworkForRestart) ConfigChanged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.configChanged
}

func (m *mockNetworkForRestart) SaveConfigHash() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saveHashCalled = true
	return nil
}

// --- mock runtime for restart tests ---

type mockRuntimeForRestart struct {
	mu             sync.Mutex
	stopCalls      []string
	startCalls     []string
	lastStartNetNS string
	running        map[string]bool
	watchExitsFn   func(context.Context, func(domain.ExitEvent)) error
}

func (m *mockRuntimeForRestart) Create(_ context.Context, _, _, _ string, _ ...domain.CreateOpt) error {
	return nil
}

func (m *mockRuntimeForRestart) Start(_ context.Context, id string, opts ...domain.CreateOpt) error {
	var cfg domain.CreateConfig
	for _, o := range opts {
		o(&cfg)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startCalls = append(m.startCalls, id)
	m.lastStartNetNS = cfg.NetNSPath
	return nil
}

func (m *mockRuntimeForRestart) Stop(_ context.Context, id string, _ ...domain.StopOpt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopCalls = append(m.stopCalls, id)
	return nil
}

func (m *mockRuntimeForRestart) CheckCreate(context.Context, string, string, string, ...domain.CreateOpt) error {
	return nil
}

func (m *mockRuntimeForRestart) Recreate(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	return m.Create(ctx, id, image, runtime, opts...)
}

func (m *mockRuntimeForRestart) Delete(_ context.Context, _ string) error {
	return nil
}

func (m *mockRuntimeForRestart) Exec(_ context.Context, _ string, _ []string) (*domain.ExecResult, error) {
	return &domain.ExecResult{ExitCode: 0}, nil
}

func (m *mockRuntimeForRestart) ExecStream(_ context.Context, _ string, _ []string, _, _ io.Writer) (int, error) {
	return 0, nil
}

func (m *mockRuntimeForRestart) ExecStreamWithOptions(ctx context.Context, id string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	code, err := m.ExecStream(ctx, id, opts.Cmd, stdout, stderr)
	return domain.ExecStreamResult{ExitCode: code}, err
}

func (m *mockRuntimeForRestart) ExecConsole(_ context.Context, _ string, _ []string, _, _ uint16) (*domain.ConsoleSession, error) {
	return nil, nil
}

func (m *mockRuntimeForRestart) SetSnapshotQuota(_ context.Context, _ string, _ int64) error {
	return nil
}

func (m *mockRuntimeForRestart) DetectDistro(_ context.Context, _ string) (string, error) {
	return "alpine", nil
}

func (m *mockRuntimeForRestart) ExportImage(_ context.Context, _ string, _ io.Writer) error {
	return nil
}

func (m *mockRuntimeForRestart) ImportImage(_ context.Context, _ io.Reader) (string, error) {
	return "", nil
}

func (m *mockRuntimeForRestart) WatchExits(ctx context.Context, cb func(domain.ExitEvent)) error {
	if m.watchExitsFn != nil {
		return m.watchExitsFn(ctx, cb)
	}
	return nil
}

func (m *mockRuntimeForRestart) SnapshotRootfs(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockRuntimeForRestart) CheckCloneRootfs(context.Context, string) error { return nil }

func (m *mockRuntimeForRestart) RestoreRootfs(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockRuntimeForRestart) DeleteRootfsSnapshot(_ context.Context, _ string) error {
	return nil
}

func (m *mockRuntimeForRestart) CleanupRootfsSnapshots(_ context.Context, _ string) error {
	return nil
}

func (m *mockRuntimeForRestart) TaskRunning(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running[id], nil
}

func TestRestoreVMsWithNetworkMigration(t *testing.T) {
	store := newMockStore()
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{
		configChanged: true,
		setupResult: &domain.NetworkInfo{
			IP:        "172.16.0.50",
			Gateway:   "172.16.0.1",
			NetNSPath: "/run/netns/new-ns",
		},
	}

	svc := app.NewVMService(store, rt, net, app.WithConfig(app.VMServiceConfig{
		DefaultImage:       "alpine:latest",
		DefaultRuntime:     "runc",
		NetworkAutoMigrate: true,
	}))

	ctx := context.Background()

	// Pre-populate two VMs in the store with network info.
	vm1 := &domain.VM{
		ID:            "vm-001",
		Name:          "alpha",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.10",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/old-ns-1",
		RestartPolicy: domain.RestartPolicyNone,
	}
	vm2 := &domain.VM{
		ID:            "vm-002",
		Name:          "beta",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.11",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/old-ns-2",
		RestartPolicy: domain.RestartPolicyNone,
	}
	store.Create(ctx, vm1) //nolint:errcheck
	store.Create(ctx, vm2) //nolint:errcheck

	svc.RestoreVMs(ctx)

	// Verify teardown was called for both VMs.
	net.mu.Lock()
	defer net.mu.Unlock()

	if len(net.teardownCalls) != 2 {
		t.Fatalf("expected 2 teardown calls, got %d", len(net.teardownCalls))
	}
	if len(net.setupCalls) != 2 {
		t.Fatalf("expected 2 setup calls, got %d", len(net.setupCalls))
	}
	if !net.resetCalled {
		t.Fatal("expected ResetNetwork to be called")
	}
	if !net.saveHashCalled {
		t.Fatal("expected SaveConfigHash to be called")
	}

	// Verify WithPreferredIP was passed with the previous IP.
	if ip, ok := net.setupPreferredIP["vm-001"]; !ok || ip != "172.16.0.10" {
		t.Errorf("vm-001 preferred IP: got %q, want %q", ip, "172.16.0.10")
	}
	if ip, ok := net.setupPreferredIP["vm-002"]; !ok || ip != "172.16.0.11" {
		t.Errorf("vm-002 preferred IP: got %q, want %q", ip, "172.16.0.11")
	}

	// Verify store was updated with new network info.
	got1, _ := store.Get(ctx, "vm-001")
	if got1.IP != "172.16.0.50" {
		t.Errorf("vm1 IP: got %q, want %q", got1.IP, "172.16.0.50")
	}
	if got1.NetNSPath != "/run/netns/new-ns" {
		t.Errorf("vm1 NetNSPath: got %q, want %q", got1.NetNSPath, "/run/netns/new-ns")
	}

	got2, _ := store.Get(ctx, "vm-002")
	if got2.IP != "172.16.0.50" {
		t.Errorf("vm2 IP: got %q, want %q", got2.IP, "172.16.0.50")
	}
}

func TestRestoreVMsNoMigration(t *testing.T) {
	store := newMockStore()
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{
		configChanged: false,
		setupResult: &domain.NetworkInfo{
			IP:        "172.16.0.50",
			Gateway:   "172.16.0.1",
			NetNSPath: "/run/netns/new-ns",
		},
	}

	svc := app.NewVMService(store, rt, net, app.WithConfig(app.VMServiceConfig{
		DefaultImage:       "alpine:latest",
		DefaultRuntime:     "runc",
		NetworkAutoMigrate: true,
	}))

	ctx := context.Background()

	vm := &domain.VM{
		ID:            "vm-001",
		Name:          "alpha",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.10",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/old-ns",
		RestartPolicy: domain.RestartPolicyNone,
	}
	store.Create(ctx, vm) //nolint:errcheck

	svc.RestoreVMs(ctx)

	net.mu.Lock()
	defer net.mu.Unlock()

	if len(net.teardownCalls) != 0 {
		t.Fatalf("expected 0 teardown calls, got %d", len(net.teardownCalls))
	}
	if len(net.setupCalls) != 0 {
		t.Fatalf("expected 0 setup calls, got %d", len(net.setupCalls))
	}
	if !net.saveHashCalled {
		t.Fatal("expected SaveConfigHash to be called (for ensuring hash exists)")
	}

	// Verify store was NOT updated (IP should be unchanged).
	got, _ := store.Get(ctx, "vm-001")
	if got.IP != "172.16.0.10" {
		t.Errorf("vm IP should be unchanged: got %q, want %q", got.IP, "172.16.0.10")
	}
}

func TestRestoreVMsMigrationDisabled(t *testing.T) {
	store := newMockStore()
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{
		configChanged: true,
		setupResult: &domain.NetworkInfo{
			IP:        "172.16.0.50",
			Gateway:   "172.16.0.1",
			NetNSPath: "/run/netns/new-ns",
		},
	}

	svc := app.NewVMService(store, rt, net, app.WithConfig(app.VMServiceConfig{
		DefaultImage:       "alpine:latest",
		DefaultRuntime:     "runc",
		NetworkAutoMigrate: false,
	}))

	ctx := context.Background()

	vm := &domain.VM{
		ID:            "vm-001",
		Name:          "alpha",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.10",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/old-ns",
		RestartPolicy: domain.RestartPolicyNone,
	}
	store.Create(ctx, vm) //nolint:errcheck

	svc.RestoreVMs(ctx)

	net.mu.Lock()
	defer net.mu.Unlock()

	if len(net.teardownCalls) != 0 {
		t.Fatalf("expected 0 teardown calls, got %d", len(net.teardownCalls))
	}
	if len(net.setupCalls) != 0 {
		t.Fatalf("expected 0 setup calls, got %d", len(net.setupCalls))
	}
	if !net.saveHashCalled {
		t.Fatal("expected SaveConfigHash to be called even when migration disabled")
	}

	// Verify store was NOT updated (IP should be unchanged).
	got, _ := store.Get(ctx, "vm-001")
	if got.IP != "172.16.0.10" {
		t.Errorf("vm IP should be unchanged: got %q, want %q", got.IP, "172.16.0.10")
	}
}

func TestRestoreVMsWithNetworkMigration_PreservesCustomNetwork(t *testing.T) {
	store := newMockStore()
	netStore := newFakeNetStore(store)
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{
		configChanged: true,
		setupResult: &domain.NetworkInfo{
			IP:        "10.89.9.20",
			Gateway:   "10.89.9.1",
			NetNSPath: "/run/netns/migrated-custom",
		},
	}

	ctx := context.Background()
	customNet := &domain.VirtualNetwork{
		ID:         "net-custom-1",
		Name:       "custom-sbx",
		BridgeName: "nxv-cust1",
		CIDR:       "10.89.9.0/24",
		Gateway:    "10.89.9.1",
		Isolation:  domain.NetworkIsolationSandbox,
	}
	if err := netStore.CreateNetwork(ctx, customNet); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	svc := app.NewVMService(store, rt, net,
		app.WithNetworkStore(netStore),
		app.WithConfig(app.VMServiceConfig{
			DefaultImage:       "alpine:latest",
			DefaultRuntime:     "io.containerd.kata.v2",
			NetworkAutoMigrate: true,
		}),
	)

	vm := &domain.VM{
		ID:            "vm-cust",
		Name:          "custom-kata",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateStopped,
		NetworkID:     customNet.ID,
		IP:            "10.89.9.20",
		Gateway:       "10.89.9.1",
		NetNSPath:     "/run/netns/old-cust",
		RestartPolicy: domain.RestartPolicyOnBoot,
	}
	store.Create(ctx, vm) //nolint:errcheck

	svc.RestoreVMs(ctx)

	net.mu.Lock()
	cfg := net.setupConfigs["vm-cust"]
	teardowns := len(net.teardownCalls)
	setups := len(net.setupCalls)
	net.mu.Unlock()

	if teardowns != 1 || setups != 1 {
		t.Fatalf("expected 1 teardown + 1 setup during migration (no duplicate refresh), got teardown=%d setup=%d", teardowns, setups)
	}
	if cfg.NetworkID != customNet.ID || cfg.BridgeName != customNet.BridgeName || cfg.Subnet != customNet.CIDR {
		t.Fatalf("migrate setup cfg = %+v, want custom net (%s, %s, %s)", cfg, customNet.ID, customNet.BridgeName, customNet.CIDR)
	}
	if cfg.PreferredIP != "10.89.9.20" {
		t.Fatalf("migrate PreferredIP = %q, want 10.89.9.20", cfg.PreferredIP)
	}
	if rt.lastStartNetNS != "/run/netns/migrated-custom" {
		t.Fatalf("runtime Start NetNS = %q, want /run/netns/migrated-custom", rt.lastStartNetNS)
	}
}

func TestRestoreVMs_KataRefreshesNetNS(t *testing.T) {
	store := newMockStore()
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{
		configChanged: false,
		setupResult: &domain.NetworkInfo{
			IP:        "172.16.0.42",
			Gateway:   "172.16.0.1",
			NetNSPath: "/run/netns/refreshed-kata",
		},
	}

	svc := app.NewVMService(store, rt, net, app.WithConfig(app.VMServiceConfig{
		DefaultImage:   "alpine:latest",
		DefaultRuntime: "io.containerd.kata.v2",
	}))

	ctx := context.Background()
	vm := &domain.VM{
		ID:            "vm-kata-boot",
		Name:          "kata-boot",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.42",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/old-kata",
		RestartPolicy: domain.RestartPolicyOnBoot,
	}
	store.Create(ctx, vm) //nolint:errcheck

	svc.RestoreVMs(ctx)

	net.mu.Lock()
	teardowns := append([]string(nil), net.teardownCalls...)
	setups := append([]string(nil), net.setupCalls...)
	prefIP := net.setupPreferredIP["vm-kata-boot"]
	net.mu.Unlock()

	if len(teardowns) != 1 || len(setups) != 1 || teardowns[0] != "vm-kata-boot" || setups[0] != "vm-kata-boot" {
		t.Fatalf("expected Kata RestoreVMs netns refresh, got teardowns=%v setups=%v", teardowns, setups)
	}
	if prefIP != "172.16.0.42" {
		t.Fatalf("preferredIP = %q, want 172.16.0.42", prefIP)
	}
	if rt.lastStartNetNS != "/run/netns/refreshed-kata" {
		t.Fatalf("runtime Start NetNS = %q, want /run/netns/refreshed-kata", rt.lastStartNetNS)
	}
}

func TestCrashMonitor_ReapsExitedTask(t *testing.T) {
	store := newMockStore()
	reaped := make(chan string, 1)
	rt := &mockRuntimeForRestart{
		watchExitsFn: func(ctx context.Context, cb func(domain.ExitEvent)) error {
			cb(domain.ExitEvent{ContainerID: "vm-exit-1", ExitCode: 1})
			select {
			case reaped <- "done":
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		},
	}

	svc := app.NewVMService(store, rt, &mockNetworkForRestart{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	vm := &domain.VM{
		ID:            "vm-exit-1",
		Name:          "one-shot",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateRunning,
		RestartPolicy: domain.RestartPolicyNone,
	}
	store.Create(ctx, vm) //nolint:errcheck

	svc.StartCrashMonitor(ctx)
	<-reaped
	eventually(t, "exit to be handled", svc.ExitsHandled)

	rt.mu.Lock()
	stopCalls := append([]string(nil), rt.stopCalls...)
	rt.mu.Unlock()
	got, _ := store.Get(ctx, "vm-exit-1")
	if len(stopCalls) != 1 || stopCalls[0] != "vm-exit-1" {
		t.Fatalf("crash monitor stopCalls = %v, want [vm-exit-1]", stopCalls)
	}
	if got.State != domain.VMStateStopped {
		t.Fatalf("vm state = %q, want stopped", got.State)
	}
}

func TestRestoreVMs_ReconnectsRunningVMsAndPreservesAcrossMigration(t *testing.T) {
	store := newMockStore()
	dns := newMockDNS()
	rt := &mockRuntimeForRestart{
		running: map[string]bool{
			"vm-live-none":   true,
			"vm-live-onboot": true,
		},
	}
	net := &mockNetworkForRestart{
		configChanged: true,
		setupResult: &domain.NetworkInfo{
			IP:        "172.16.0.60",
			Gateway:   "172.16.0.1",
			NetNSPath: "/run/netns/migrated-stopped",
		},
	}

	svc := app.NewVMService(store, rt, net,
		app.WithDNS(dns),
		app.WithConfig(app.VMServiceConfig{
			DefaultImage:       "alpine:latest",
			DefaultRuntime:     "io.containerd.kata.v2",
			NetworkAutoMigrate: true,
		}),
	)

	ctx := context.Background()
	store.Create(ctx, &domain.VM{
		ID:            "vm-live-none",
		Name:          "live-none",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateRunning,
		IP:            "172.16.0.10",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/live-none",
		RestartPolicy: domain.RestartPolicyNone,
	}) //nolint:errcheck
	store.Create(ctx, &domain.VM{
		ID:            "vm-live-onboot",
		Name:          "live-onboot",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.11",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/live-onboot",
		RestartPolicy: domain.RestartPolicyOnBoot,
	}) //nolint:errcheck
	store.Create(ctx, &domain.VM{
		ID:            "vm-stopped-onboot",
		Name:          "stopped-onboot",
		Runtime:       "io.containerd.kata.v2",
		State:         domain.VMStateStopped,
		IP:            "172.16.0.12",
		Gateway:       "172.16.0.1",
		NetNSPath:     "/run/netns/stopped-onboot",
		RestartPolicy: domain.RestartPolicyOnBoot,
	}) //nolint:errcheck

	svc.RestoreVMs(ctx)

	// Surviving live tasks must NOT be stopped or restarted, and must NOT have
	// their netns torn down or the shared bridge reset.
	rt.mu.Lock()
	stops := append([]string(nil), rt.stopCalls...)
	starts := append([]string(nil), rt.startCalls...)
	rt.mu.Unlock()

	if len(stops) != 1 || stops[0] != "vm-stopped-onboot" {
		t.Fatalf("stopCalls = %v, want [vm-stopped-onboot]", stops)
	}
	if len(starts) != 1 || starts[0] != "vm-stopped-onboot" {
		t.Fatalf("startCalls = %v, want [vm-stopped-onboot]", starts)
	}

	net.mu.Lock()
	teardowns := append([]string(nil), net.teardownCalls...)
	resetCalled := net.resetCalled
	net.mu.Unlock()
	if len(teardowns) != 1 || teardowns[0] != "vm-stopped-onboot" {
		t.Fatalf("teardownCalls = %v, want [vm-stopped-onboot]", teardowns)
	}
	if resetCalled {
		t.Fatal("ResetNetwork must not run when live VMs remain attached")
	}

	gotLiveNone, _ := store.Get(ctx, "vm-live-none")
	gotLiveOnBoot, _ := store.Get(ctx, "vm-live-onboot")
	if gotLiveNone.State != domain.VMStateRunning || gotLiveOnBoot.State != domain.VMStateRunning {
		t.Fatalf("live VM states = (%s, %s), want both running", gotLiveNone.State, gotLiveOnBoot.State)
	}
	if dns.records["live-none"] != "172.16.0.10" || dns.records["live-onboot"] != "172.16.0.11" {
		t.Fatalf("reconnected DNS records = %v", dns.records)
	}
}

func TestRestoreVMs_RestoresCustomBridgeForwardingAndFirewall(t *testing.T) {
	store := newMockStore()
	netStore := newFakeNetStore(store)
	fw := &fakeFirewall{}
	rt := &mockRuntimeForRestart{}
	net := &mockNetworkForRestart{}

	ctx := context.Background()
	if err := netStore.CreateNetwork(ctx, &domain.VirtualNetwork{
		ID:         "net-sr",
		Name:       "showrunner",
		BridgeName: "nxv-showrun",
		CIDR:       "172.22.0.0/24",
		Gateway:    "172.22.0.1",
		Isolation:  domain.NetworkIsolationSandbox,
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	svc := app.NewVMService(store, rt, net,
		app.WithNetworkStore(netStore),
		app.WithFirewall(fw),
	)

	svc.RestoreVMs(ctx)

	net.mu.Lock()
	bridges := append([]string(nil), net.forwardedBridges...)
	net.mu.Unlock()
	if len(bridges) != 1 || bridges[0] != "nxv-showrun" {
		t.Fatalf("EnsureForwarding calls = %v, want [nxv-showrun]", bridges)
	}
	if fw.syncCalls != 1 || fw.lastNets != 1 {
		t.Fatalf("firewall sync = (calls=%d, nets=%d), want (1, 1)", fw.syncCalls, fw.lastNets)
	}
}

func TestCrashMonitor_RecordsExitAndEmitsEvent(t *testing.T) {
	for _, tc := range []struct {
		code       uint32
		wantReason string
	}{
		{0, domain.ExitReasonExited},
		{3, domain.ExitReasonCrashed},
	} {
		t.Run(tc.wantReason, func(t *testing.T) {
			store := newMockStore()
			fired := make(chan struct{})
			rt := &mockRuntimeForRestart{
				watchExitsFn: func(ctx context.Context, cb func(domain.ExitEvent)) error {
					cb(domain.ExitEvent{ContainerID: "vm-1", ExitCode: tc.code})
					cb(domain.ExitEvent{ContainerID: "vm-gone", ExitCode: 1}) // unknown VM: ignored
					close(fired)
					<-ctx.Done()
					return ctx.Err()
				},
			}
			svc := app.NewVMService(store, rt, &mockNetworkForRestart{}, app.WithConfig(app.VMServiceConfig{NodeID: "node-a"}))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store.Create(ctx, &domain.VM{ //nolint:errcheck
				ID: "vm-1", Name: "job", Owner: "agent-x", State: domain.VMStateRunning, RestartPolicy: domain.RestartPolicyNone,
			})
			events, unsubscribe := svc.SubscribeEvents()
			defer unsubscribe()

			svc.StartCrashMonitor(ctx)
			<-fired
			eventually(t, "exit to be handled", svc.ExitsHandled)

			got, _ := store.Get(ctx, "vm-1")
			if got.State != domain.VMStateStopped || got.StoppedAt == nil || got.LastExitCode == nil ||
				*got.LastExitCode != int(tc.code) || got.ExitReason != tc.wantReason {
				t.Fatalf("vm after exit = %+v", got)
			}
			ev := <-events
			if ev.Type != app.VMEventExited || ev.VMID != "vm-1" || ev.VMName != "job" || ev.Owner != "agent-x" ||
				ev.NodeID != "node-a" || ev.ExitCode == nil || *ev.ExitCode != int(tc.code) || ev.Reason != tc.wantReason {
				t.Fatalf("event = %+v", ev)
			}
			select {
			case extra := <-events:
				t.Fatalf("unexpected extra event %+v", extra)
			default:
			}
		})
	}
}

func TestCrashMonitor_IgnoresExitOfStoppedVM(t *testing.T) {
	store := newMockStore()
	fired := make(chan struct{})
	rt := &mockRuntimeForRestart{
		watchExitsFn: func(ctx context.Context, cb func(domain.ExitEvent)) error {
			cb(domain.ExitEvent{ContainerID: "vm-1", ExitCode: 143}) // late exit event of a VM stopped through the API
			close(fired)
			<-ctx.Done()
			return ctx.Err()
		},
	}
	svc := app.NewVMService(store, rt, &mockNetworkForRestart{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.Create(ctx, &domain.VM{ID: "vm-1", Name: "svc", State: domain.VMStateRunning, RestartPolicy: domain.RestartPolicyAlways}) //nolint:errcheck
	store.RecordExit(ctx, "vm-1", nil, domain.ExitReasonStopped, "", time.Now())                                                    //nolint:errcheck
	events, unsubscribe := svc.SubscribeEvents()
	defer unsubscribe()

	svc.StartCrashMonitor(ctx)
	<-fired
	eventually(t, "exit to be handled", svc.ExitsHandled)
	got, _ := store.Get(ctx, "vm-1")
	if got.ExitReason != domain.ExitReasonStopped || got.LastExitCode != nil || got.State != domain.VMStateStopped {
		t.Fatalf("stopped VM's exit overwritten: %+v", got)
	}
	rt.mu.Lock()
	starts := len(rt.startCalls)
	rt.mu.Unlock()
	if starts != 0 {
		t.Fatalf("stopped VM restarted %d times", starts)
	}
	select {
	case ev := <-events:
		t.Fatalf("unexpected event %+v", ev)
	default:
	}
}

// on-boot brings back what the host or the daemon took down, not VMs that
// exited on their own, such as an agent that put itself to sleep.
func TestRestoreVMs_OnBootSkipsSelfExitedRestoresRunning(t *testing.T) {
	const sleepCode = 75
	type env struct {
		*stopEnv
		// selfExit ends the VM's main process and lets the crash monitor record it.
		selfExit func(id string, ev domain.ExitEvent, wantReason string)
	}
	hostCrash := func(e env, id string) { e.rt.setRunning(id, false) }

	for _, tc := range []struct {
		name   string
		policy domain.RestartPolicy
		before func(e env, id string)
		want   domain.VMState
	}{
		{"running when the host crashed", domain.RestartPolicyOnBoot, hostCrash, domain.VMStateRunning},
		{"stopped by nexus shutdown", domain.RestartPolicyOnBoot, func(e env, id string) {
			e.svc.Shutdown(context.Background())
			if vm := e.get(id); vm.State != domain.VMStateStopped || vm.ExitReason != "" || vm.LastExitCode != nil || vm.StopHold {
				e.t.Fatalf("vm after shutdown = %+v", vm)
			}
		}, domain.VMStateRunning},
		{"exited with code 0", domain.RestartPolicyOnBoot, func(e env, id string) {
			e.selfExit(id, domain.ExitEvent{}, domain.ExitReasonExited)
		}, domain.VMStateStopped},
		{"exited with a sleep code", domain.RestartPolicyOnBoot, func(e env, id string) {
			e.selfExit(id, domain.ExitEvent{ExitCode: sleepCode}, domain.ExitReasonCrashed)
		}, domain.VMStateStopped},
		{"stopped through the api", domain.RestartPolicyOnBoot, func(e env, id string) {
			if err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{Force: true}); err != nil {
				e.t.Fatal(err)
			}
			if !e.get(id).StopHold {
				e.t.Fatal("explicit stop did not hold the vm")
			}
		}, domain.VMStateStopped},
		{"runtime lost", domain.RestartPolicyOnBoot, func(e env, id string) {
			code := 255
			hostCrash(e, id)
			if err := e.store.RecordExit(context.Background(), id, &code, domain.ExitReasonRuntimeLost, "", time.Now()); err != nil {
				e.t.Fatal(err)
			}
		}, domain.VMStateRunning},
		{"exited, slept through a reboot, started, host crashed", domain.RestartPolicyOnBoot, func(e env, id string) {
			ctx := context.Background()
			e.selfExit(id, domain.ExitEvent{ExitCode: sleepCode}, domain.ExitReasonCrashed)
			e.boot()
			e.svc.RestoreVMs(ctx)
			if vm := e.get(id); vm.State != domain.VMStateStopped {
				e.t.Fatalf("sleeping vm woken by the first reboot: %+v", vm)
			}
			if err := e.svc.StartVM(ctx, id); err != nil {
				e.t.Fatal(err)
			}
			if vm := e.get(id); vm.ExitReason != "" || vm.LastExitCode != nil {
				e.t.Fatalf("start kept the exit: %+v", vm)
			}
			hostCrash(e, id)
		}, domain.VMStateRunning},
		{"always, exited", domain.RestartPolicyAlways, func(e env, id string) {
			// The fake clock never fires the pending restart.
			e.selfExit(id, domain.ExitEvent{ExitCode: sleepCode}, domain.ExitReasonCrashed)
		}, domain.VMStateRunning},
		// An automatic restart keeps the exit of the run before it, which must
		// not count as the reason for a later shutdown.
		{"old exit, then stopped by nexus shutdown", domain.RestartPolicyOnBoot, func(e env, id string) {
			ctx, code := context.Background(), 1
			if err := e.store.RecordExit(ctx, id, &code, domain.ExitReasonCrashed, "", time.Now()); err != nil {
				e.t.Fatal(err)
			}
			if err := e.store.UpdateState(ctx, id, domain.VMStateRunning, time.Now()); err != nil {
				e.t.Fatal(err)
			}
			e.svc.Shutdown(ctx)
			if vm := e.get(id); vm.State != domain.VMStateStopped {
				e.t.Fatalf("vm after shutdown = %+v", vm)
			}
		}, domain.VMStateRunning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := env{stopEnv: newStopEnv(t)}
			e.cfg.DetachOnShutdown = false
			var next domain.ExitEvent
			cr := &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{})}
			cr.next = func(id string) domain.ExitEvent { next.ContainerID = id; return next }
			e.svc = app.NewVMService(e.store, cr, &mockNetworkForRestart{setupResult: &domain.NetworkInfo{}},
				app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after))
			e.svc.StartCrashMonitor(ctx)
			e.selfExit = func(id string, ev domain.ExitEvent, wantReason string) {
				t.Helper()
				next = ev
				e.rt.exit(id)
				cr.events <- id
				<-cr.seen
				eventually(t, "exit to be handled", e.svc.ExitsHandled)
				vm := e.get(id)
				if vm.State != domain.VMStateStopped || vm.ExitReason != wantReason || vm.StopHold ||
					vm.LastExitCode == nil || *vm.LastExitCode != int(ev.ExitCode) {
					t.Fatalf("vm after its own exit = %+v", vm)
				}
			}

			id := e.run(domain.CreateVMParams{RestartPolicy: tc.policy, RestartStrategy: domain.RestartStrategyBackoff})
			tc.before(e, id)
			e.boot()
			e.svc.RestoreVMs(ctx)
			if vm := e.get(id); vm.State != tc.want {
				t.Fatalf("state after boot = %s, want %s: %+v", vm.State, tc.want, vm)
			}
			if running, _ := e.rt.TaskRunning(ctx, id); running != (tc.want == domain.VMStateRunning) {
				t.Fatalf("task running after boot = %v, want state %s", running, tc.want)
			}
		})
	}
}
