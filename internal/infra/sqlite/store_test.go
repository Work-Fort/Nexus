// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// openTestStore opens an in-memory SQLite store and returns it as the infra.Store
// port interface. All tests exercise the domain-level port contract, not
// SQLite-specific internals. See architecture-reference.md §"Test Fixture Return Types".
func openTestStore(t *testing.T) infra.Store {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestStoreCreateAndGet(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	vm := &domain.VM{
		ID:              "vm-001",
		Name:            "test-agent",
		Tags:            []string{"agent"},
		State:           domain.VMStateCreated,
		Image:           "alpine:latest",
		Runtime:         "io.containerd.runc.v2",
		RestartPolicy:   domain.RestartPolicyNone,
		RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt:       time.Now().UTC().Truncate(time.Millisecond),
	}

	if err := store.Create(ctx, vm); err != nil {
		t.Fatalf("create: %v", err)
	}

	got, err := store.Get(ctx, "vm-001")
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	if got.Name != "test-agent" {
		t.Errorf("name = %q, want %q", got.Name, "test-agent")
	}
	if len(got.Tags) != 1 || got.Tags[0] != "agent" {
		t.Errorf("tags = %v, want [agent]", got.Tags)
	}
	if got.State != domain.VMStateCreated {
		t.Errorf("state = %q, want %q", got.State, domain.VMStateCreated)
	}
}

func TestStoreGetNotFound(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	_, err := store.Get(ctx, "nonexistent")
	if err != domain.ErrNotFound {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestStoreGetByName(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	vm := &domain.VM{
		ID:              "vm-002",
		Name:            "deploy-agent",
		Tags:            []string{"agent"},
		State:           domain.VMStateCreated,
		Image:           "alpine:latest",
		Runtime:         "io.containerd.runc.v2",
		RestartPolicy:   domain.RestartPolicyNone,
		RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt:       time.Now().UTC().Truncate(time.Millisecond),
	}
	store.Create(ctx, vm)

	got, err := store.GetByName(ctx, "deploy-agent")
	if err != nil {
		t.Fatalf("get by name: %v", err)
	}
	if got.ID != "vm-002" {
		t.Errorf("id = %q, want %q", got.ID, "vm-002")
	}
}

func TestStoreList(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	store.Create(ctx, &domain.VM{ID: "a1", Name: "agent-1", Tags: []string{"agent"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc", RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now})
	store.Create(ctx, &domain.VM{ID: "s1", Name: "svc-1", Tags: []string{"service"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc", RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now})

	// List all
	vms, err := store.List(ctx, domain.VMFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(vms) != 2 {
		t.Fatalf("list count = %d, want 2", len(vms))
	}

	// List by tag
	vms, err = store.List(ctx, domain.VMFilter{Tags: []string{"agent"}})
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	if len(vms) != 1 {
		t.Fatalf("agent count = %d, want 1", len(vms))
	}
	if vms[0].Name != "agent-1" {
		t.Errorf("name = %q, want %q", vms[0].Name, "agent-1")
	}
}

func TestStoreUpdateState(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	store.Create(ctx, &domain.VM{ID: "vm-1", Name: "test", Tags: []string{"agent"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc", RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now})

	// Start
	startTime := now.Add(time.Second)
	if err := store.UpdateState(ctx, "vm-1", domain.VMStateRunning, startTime); err != nil {
		t.Fatalf("update to running: %v", err)
	}
	got, _ := store.Get(ctx, "vm-1")
	if got.State != domain.VMStateRunning {
		t.Errorf("state = %q, want running", got.State)
	}
	if got.StartedAt == nil {
		t.Fatal("started_at is nil")
	}

	// Stop
	stopTime := now.Add(2 * time.Second)
	if err := store.UpdateState(ctx, "vm-1", domain.VMStateStopped, stopTime); err != nil {
		t.Fatalf("update to stopped: %v", err)
	}
	got, _ = store.Get(ctx, "vm-1")
	if got.State != domain.VMStateStopped {
		t.Errorf("state = %q, want stopped", got.State)
	}
	if got.StoppedAt == nil {
		t.Fatal("stopped_at is nil")
	}
}

func TestStoreDelete(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	store.Create(ctx, &domain.VM{ID: "vm-del", Name: "deleteme", Tags: []string{"agent"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc", RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now})

	if err := store.Delete(ctx, "vm-del"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	_, err := store.Get(ctx, "vm-del")
	if err != domain.ErrNotFound {
		t.Errorf("after delete: err = %v, want ErrNotFound", err)
	}
}

func TestStoreNodeIDScopingAndDrivePersistence(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	if err := store.Create(ctx, &domain.VM{
		ID: "vm-n1", NodeID: "node-1", Name: "one", Tags: []string{"prod"},
		State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, &domain.VM{
		ID: "vm-n2", NodeID: "node-2", Name: "two", Tags: []string{"prod"},
		State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	vms, err := store.List(ctx, domain.VMFilter{NodeID: "node-1"})
	if err != nil || len(vms) != 1 || vms[0].ID != "vm-n1" || vms[0].NodeID != "node-1" {
		t.Fatalf("List(NodeID=node-1) = (%+v, %v)", vms, err)
	}
	tagged, err := store.List(ctx, domain.VMFilter{NodeID: "node-2", Tags: []string{"prod"}})
	if err != nil || len(tagged) != 1 || tagged[0].ID != "vm-n2" {
		t.Fatalf("List(NodeID=node-2, Tags=[prod]) = (%+v, %v)", tagged, err)
	}

	if err := store.CreateDrive(ctx, &domain.Drive{
		ID: "drv-n1", NodeID: "node-1", Name: "vol-1", SizeBytes: 1 << 30, MountPath: "/data", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	gotDrv, err := store.GetDrive(ctx, "drv-n1")
	if err != nil || gotDrv.NodeID != "node-1" {
		t.Fatalf("GetDrive = (%+v, %v), want NodeID=node-1", gotDrv, err)
	}
}

func TestStoreVirtualNetworksAndVMNetworkID(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	net1 := &domain.VirtualNetwork{
		ID:         "net-1",
		NodeID:     "node-1",
		Name:       "team-alpha",
		CIDR:       "10.89.1.0/24",
		Gateway:    "10.89.1.1",
		BridgeName: "nxv-net1",
		Isolation:  domain.NetworkIsolationVPC,
		VPNExpose:  true,
		FirewallRules: []domain.FirewallRule{
			{
				ID:        "r-https",
				Direction: domain.FirewallDirectionIngress,
				Action:    domain.FirewallActionAllow,
				Protocol:  domain.FirewallProtocolTCP,
				Port:      443,
				CIDR:      "100.64.0.0/10",
				Priority:  10,
			},
		},
		CreatedAt: now,
	}
	if err := store.CreateNetwork(ctx, net1); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if err := store.CreateNetwork(ctx, net1); err != domain.ErrAlreadyExists {
		t.Fatalf("duplicate CreateNetwork = %v, want ErrAlreadyExists", err)
	}

	got, err := store.ResolveNetwork(ctx, "team-alpha")
	if err != nil {
		t.Fatalf("ResolveNetwork: %v", err)
	}
	if got.ID != "net-1" || !got.VPNExpose || len(got.FirewallRules) != 1 || got.FirewallRules[0].Port != 443 {
		t.Fatalf("unexpected resolved network: %+v", got)
	}

	listed, err := store.ListNetworks(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListNetworks = (%+v, %v)", listed, err)
	}

	if err := store.Create(ctx, &domain.VM{
		ID: "vm-vpc-1", NodeID: "node-1", Name: "alpha-1", NetworkID: "net-1",
		State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}); err != nil {
		t.Fatalf("Create VM with NetworkID: %v", err)
	}

	gotVM, err := store.Get(ctx, "vm-vpc-1")
	if err != nil || gotVM.NetworkID != "net-1" {
		t.Fatalf("Get VM = (%+v, %v), want NetworkID=net-1", gotVM, err)
	}
	count, err := store.CountVMsInNetwork(ctx, "net-1")
	if err != nil || count != 1 {
		t.Fatalf("CountVMsInNetwork = (%d, %v), want 1", count, err)
	}

	if err := store.UpdateNetworkPolicy(ctx, "net-1", domain.NetworkIsolationStrict, false, nil); err != nil {
		t.Fatalf("UpdateNetworkPolicy: %v", err)
	}
	updated, err := store.GetNetwork(ctx, "net-1")
	if err != nil {
		t.Fatalf("GetNetwork after policy update: %v", err)
	}
	if updated.Isolation != domain.NetworkIsolationStrict || updated.VPNExpose || len(updated.FirewallRules) != 0 {
		t.Fatalf("unexpected updated network: %+v", updated)
	}

	if err := store.DeleteNetwork(ctx, "net-1"); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if _, err := store.GetNetwork(ctx, "net-1"); err != domain.ErrNotFound {
		t.Fatalf("after DeleteNetwork err = %v, want ErrNotFound", err)
	}
}

func TestStoreVMResourcesAndDriveOwner(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	vm := &domain.VM{
		ID:              "vm-res-1",
		NodeID:          "node-1",
		Owner:           "agent-builder",
		Name:            "builder-1",
		State:           domain.VMStateCreated,
		Image:           "alpine:latest",
		Runtime:         "runc",
		RootSize:        4 << 30,
		Cores:           8,
		MemoryMiB:       16 << 10,
		IdleTimeoutSec:  900,
		MaxDurationSec:  3600,
		Shares:          []string{"ca-bundle", "workfort-tools"},
		RestartPolicy:   domain.RestartPolicyNone,
		RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt:       now,
	}
	if err := store.Create(ctx, vm); err != nil {
		t.Fatalf("Create VM: %v", err)
	}

	gotVM, err := store.Get(ctx, vm.ID)
	if err != nil {
		t.Fatalf("Get VM: %v", err)
	}
	if gotVM.Owner != "agent-builder" || gotVM.Cores != 8 || gotVM.MemoryMiB != 16<<10 || gotVM.IdleTimeoutSec != 900 || gotVM.MaxDurationSec != 3600 || len(gotVM.Shares) != 2 || gotVM.Shares[0] != "ca-bundle" || gotVM.Shares[1] != "workfort-tools" {
		t.Fatalf("Get VM resource fields = %+v", gotVM)
	}

	listedVMs, err := store.List(ctx, domain.VMFilter{})
	if err != nil || len(listedVMs) != 1 {
		t.Fatalf("List VMs = (%d, %v)", len(listedVMs), err)
	}
	if listedVMs[0].Owner != "agent-builder" || listedVMs[0].IdleTimeoutSec != 900 || listedVMs[0].MaxDurationSec != 3600 {
		t.Fatalf("List VM resource fields = %+v", listedVMs[0])
	}

	d := &domain.Drive{
		ID:        "drv-1",
		NodeID:    "node-1",
		Owner:     "agent-builder",
		Name:      "cache-vol",
		SizeBytes: 6 << 30,
		MountPath: "/cache",
		CreatedAt: now,
	}
	if err := store.CreateDrive(ctx, d); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	if err := store.AttachDrive(ctx, d.ID, vm.ID, false); err != nil {
		t.Fatalf("AttachDrive: %v", err)
	}

	for _, fn := range []func() (*domain.Drive, error){
		func() (*domain.Drive, error) { return store.GetDrive(ctx, d.ID) },
		func() (*domain.Drive, error) { return store.GetDriveByName(ctx, d.Name) },
		func() (*domain.Drive, error) { return store.ResolveDrive(ctx, d.Name) },
	} {
		gotD, err := fn()
		if err != nil || gotD.Owner != "agent-builder" {
			t.Fatalf("drive lookup = (%+v, %v), want owner=agent-builder", gotD, err)
		}
	}

	allDrives, err := store.ListDrives(ctx)
	if err != nil || len(allDrives) != 1 || allDrives[0].Owner != "agent-builder" {
		t.Fatalf("ListDrives = (%+v, %v)", allDrives, err)
	}
	vmDrives, err := store.GetDrivesByVM(ctx, vm.ID)
	if err != nil || len(vmDrives) != 1 || vmDrives[0].Owner != "agent-builder" {
		t.Fatalf("GetDrivesByVM = (%+v, %v)", vmDrives, err)
	}
}

func TestStoreVMExitMetadata(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	vm := &domain.VM{
		ID: "vm-exit-1", Name: "exit-1", State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		StoppedTTLSec: 300, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}
	if err := store.Create(ctx, vm); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.UpdateState(ctx, vm.ID, domain.VMStateRunning, now); err != nil {
		t.Fatalf("UpdateState: %v", err)
	}
	stoppedAt := now.Add(time.Minute)
	code := 3
	if err := store.RecordExit(ctx, vm.ID, &code, domain.ExitReasonCrashed, "shim\ngone "+strings.Repeat("x", 600), stoppedAt); err != nil {
		t.Fatalf("RecordExit: %v", err)
	}
	got, err := store.Get(ctx, vm.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != domain.VMStateStopped || got.StoppedAt == nil || !got.StoppedAt.Equal(stoppedAt) ||
		got.LastExitCode == nil || *got.LastExitCode != 3 || got.ExitReason != domain.ExitReasonCrashed || got.StoppedTTLSec != 300 ||
		!strings.HasPrefix(got.ExitDetail, "shim gone xxx") || len(got.ExitDetail) != domain.MaxExitDetail {
		t.Fatalf("after crash: %+v", got)
	}
	listed, err := store.List(ctx, domain.VMFilter{})
	if err != nil || len(listed) != 1 || listed[0].ExitDetail != got.ExitDetail || listed[0].LastExitCode == nil || *listed[0].LastExitCode != 3 || listed[0].StoppedTTLSec != 300 {
		t.Fatalf("List = %+v, %v", listed, err)
	}
	if err := store.ClearExit(ctx, vm.ID); err != nil {
		t.Fatalf("ClearExit: %v", err)
	}
	got, _ = store.Get(ctx, vm.ID)
	if got.LastExitCode != nil || got.ExitReason != "" || got.ExitDetail != "" {
		t.Fatalf("after clear: %+v", got)
	}
	if err := store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", stoppedAt); err != nil {
		t.Fatalf("RecordExit stop: %v", err)
	}
	got, _ = store.Get(ctx, vm.ID)
	if got.LastExitCode != nil || got.ExitReason != domain.ExitReasonStopped || got.State != domain.VMStateStopped {
		t.Fatalf("after stop: %+v", got)
	}
}

func TestStoreVMStopGraceAndDrain(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	vm := &domain.VM{
		ID: "vm-drain", Name: "drain", Tags: []string{"blue"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		StopGraceSec: 60, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}
	must(t, s.Create(ctx, vm))
	must(t, s.UpdateState(ctx, vm.ID, domain.VMStateRunning, now))
	check := func(step string, grace int, deadline *time.Time, hold bool) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		must(t, err)
		listed, err := s.List(ctx, domain.VMFilter{Tags: []string{"blue"}})
		must(t, err)
		if len(listed) != 1 {
			t.Fatalf("%s: listed %d VMs", step, len(listed))
		}
		for _, v := range []*domain.VM{got, listed[0]} {
			if v.StopGraceSec != grace || v.StopHold != hold || (v.DrainDeadline == nil) != (deadline == nil) ||
				(deadline != nil && !v.DrainDeadline.Equal(*deadline)) {
				t.Fatalf("%s: %+v", step, v)
			}
		}
	}
	check("created", 60, nil, false)
	must(t, s.UpdateStopGrace(ctx, vm.ID, 0))
	check("grace reset", 0, nil, false)
	deadline := now.Add(30*time.Minute + 250*time.Millisecond)
	must(t, s.SetDrain(ctx, vm.ID, &deadline, true))
	check("draining", 0, &deadline, true)
	must(t, s.UpdateImage(ctx, vm.ID, "alpine:edge", ""))
	must(t, s.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", now))
	check("stopped", 0, nil, true)
	must(t, s.SetDrain(ctx, vm.ID, nil, false))
	check("hold cleared", 0, nil, false)
}

// The settings and what became of them round-trip, and survive an image update.
func TestStoreVMHealthCheck(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	check := &domain.HealthCheck{Command: []string{"probe", "-q"}, FailureExitCodes: []int{1, 2}, IntervalSec: 5, MaxRestarts: 4}
	vm := &domain.VM{
		ID: "vm-health", Name: "health", Tags: []string{"blue"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: at,
		HealthCheck: check, RestartMaxTries: 7,
	}
	must(s.Create(ctx, vm))
	want := domain.VM{HealthCheck: check, RestartMaxTries: 7}
	verify := func(step string) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		must(err)
		all, err := s.List(ctx, domain.VMFilter{})
		must(err)
		tagged, err := s.List(ctx, domain.VMFilter{Tags: []string{"blue"}})
		must(err)
		if len(all) != 1 || len(tagged) != 1 {
			t.Fatalf("%s: listed %d and %d VMs", step, len(all), len(tagged))
		}
		for _, v := range []*domain.VM{got, all[0], tagged[0]} {
			have := domain.VM{HealthCheck: v.HealthCheck, Health: v.Health,
				RestartMaxTries: v.RestartMaxTries, RestartTries: v.RestartTries, RestartGaveUp: v.RestartGaveUp}
			if !reflect.DeepEqual(have, want) {
				t.Fatalf("%s:\n got %+v\nwant %+v", step, have, want)
			}
		}
	}
	verify("created")
	want.Health = domain.HealthStatus{State: domain.HealthStateUnhealthy, Restarts: 3, GaveUp: true,
		LastFailure: "exit code 1", LastFailureAt: at, Restarting: true}
	must(s.SetHealthStatus(ctx, vm.ID, want.Health))
	want.RestartTries, want.RestartGaveUp = 7, true
	must(s.SetRestartTries(ctx, vm.ID, 7, true))
	verify("status set")
	must(s.UpdateImage(ctx, vm.ID, "alpine:edge", ""))
	must(s.UpdateState(ctx, vm.ID, domain.VMStateRunning, at))
	verify("image updated")
	want.RestartMaxTries, want.RestartTries, want.RestartGaveUp = 2, 0, false
	must(s.UpdateRestartMaxTries(ctx, vm.ID, 2))
	verify("limit changed")
	want.HealthCheck = &domain.HealthCheck{HTTP: &domain.HTTPHealthCheck{Port: 80, Path: "/"}}
	must(s.UpdateHealthCheck(ctx, vm.ID, want.HealthCheck))
	if got, err := s.Get(ctx, vm.ID); err != nil || !reflect.DeepEqual(got.HealthCheck, want.HealthCheck) {
		t.Fatalf("check replaced: %+v, %v", got, err)
	}
	must(s.SetHealthStatus(ctx, vm.ID, domain.HealthStatus{}))
	want.HealthCheck, want.Health = nil, domain.HealthStatus{}
	must(s.UpdateHealthCheck(ctx, vm.ID, nil))
	verify("check removed")
}

func TestStoreVMNestedContainers(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for id, nested := range map[string]bool{"vm-on": true, "vm-off": false} {
		if err := s.Create(ctx, &domain.VM{
			ID: id, Name: id + "-name", State: domain.VMStateCreated, Image: "img", Runtime: "r",
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			NestedContainers: nested, CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		// Other updates leave it alone.
		if err := s.UpdateImage(ctx, id, "other", ""); err != nil {
			t.Fatal(err)
		}
		read := map[string]func() (*domain.VM, error){
			"Get":       func() (*domain.VM, error) { return s.Get(ctx, id) },
			"GetByName": func() (*domain.VM, error) { return s.GetByName(ctx, id+"-name") },
			"Resolve":   func() (*domain.VM, error) { return s.Resolve(ctx, id) },
		}
		for what, get := range read {
			if vm, err := get(); err != nil || vm.NestedContainers != nested {
				t.Errorf("%s(%s) = %+v, %v", what, id, vm, err)
			}
		}
	}
	vms, err := s.List(ctx, domain.VMFilter{})
	if err != nil || len(vms) != 2 {
		t.Fatalf("List = %d VMs, %v", len(vms), err)
	}
	for _, vm := range vms {
		if vm.NestedContainers != (vm.ID == "vm-on") {
			t.Errorf("List: %s = %v", vm.ID, vm.NestedContainers)
		}
	}
}

func TestStoreUpdateResources(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"vm-a", "vm-b"} {
		must(s.Create(ctx, &domain.VM{
			ID: id, Name: id, Owner: "agent", State: domain.VMStateStopped, Image: "img", Runtime: "r", Cores: 2, MemoryMiB: 4 << 10,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
		}))
	}
	want, err := s.Get(ctx, "vm-a")
	must(err)
	for _, v := range [][2]int{{6, 768}, {0, 0}} {
		must(s.UpdateResources(ctx, "vm-a", v[0], v[1]))
		want.Cores, want.MemoryMiB = v[0], v[1]
		got, err := s.Get(ctx, "vm-a")
		must(err)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("after update to %v:\n got %+v\nwant %+v", v, got, want)
		}
	}
	if other, err := s.Get(ctx, "vm-b"); err != nil || other.Cores != 2 || other.MemoryMiB != 4<<10 {
		t.Errorf("other VM = %+v, %v", other, err)
	}
}

func TestStoreUpdateShares(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"vm-a", "vm-b"} {
		if err := s.Create(ctx, &domain.VM{
			ID: id, Name: id, State: domain.VMStateStopped, Image: "img", Runtime: "r", Shares: []string{"tools"},
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	want, err := s.Get(ctx, "vm-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, shares := range [][]string{{"accounts/a", "tools"}, nil} {
		if err := s.UpdateShares(ctx, "vm-a", shares); err != nil {
			t.Fatal(err)
		}
		want.Shares = shares
		if got, err := s.Get(ctx, "vm-a"); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("after update to %v:\n got %+v, %v\nwant %+v", shares, got, err, want)
		}
	}
	if other, err := s.Get(ctx, "vm-b"); err != nil || len(other.Shares) != 1 {
		t.Errorf("other VM = %+v, %v", other, err)
	}
}

func TestStoreVMRunsAs(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := &domain.VM{
		ID: "vm-runs-as", Name: "runs-as", Tags: []string{"blue"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RunsAs: "agent-1", RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	if err := s.Create(ctx, vm); err != nil {
		t.Fatal(err)
	}
	check := func(step, want string) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		listed, err := s.List(ctx, domain.VMFilter{Tags: []string{"blue"}})
		if err != nil || len(listed) != 1 {
			t.Fatalf("%s: list: %v", step, err)
		}
		if got.RunsAs != want || listed[0].RunsAs != want {
			t.Fatalf("%s: runs_as %q / %q, want %q", step, got.RunsAs, listed[0].RunsAs, want)
		}
	}
	check("created", "agent-1")
	if err := s.UpdateImage(ctx, vm.ID, "alpine:edge", ""); err != nil {
		t.Fatal(err)
	}
	check("image updated", "agent-1")
	if err := s.UpdateRunsAs(ctx, vm.ID, ""); err != nil {
		t.Fatal(err)
	}
	check("cleared", "")
	if err := s.UpdateRunsAs(ctx, vm.ID, "agent-2"); err != nil {
		t.Fatal(err)
	}
	check("set", "agent-2")
}

func TestUpdateImageTemplate(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, id := range []string{"tpl-old", "tpl-new"} {
		must(t, s.CreateTemplate(ctx, &domain.Template{
			ID: id, Name: id, Distro: id, Script: "true", CreatedAt: now, UpdatedAt: now,
		}))
	}
	must(t, s.Create(ctx, &domain.VM{
		ID: "vm-1", Name: "one", State: domain.VMStateStopped, Image: "old", Runtime: "runc",
		Init: true, TemplateID: "tpl-old", ScriptOverride: "exec init",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now,
	}))
	for _, want := range []string{"tpl-new", ""} {
		must(t, s.UpdateImage(ctx, "vm-1", "new", want))
		got, err := s.Get(ctx, "vm-1")
		must(t, err)
		if got.Image != "new" || got.TemplateID != want || !got.Init || got.ScriptOverride != "exec init" {
			t.Errorf("image %q, template %q, init %v, own script %q; want template %q",
				got.Image, got.TemplateID, got.Init, got.ScriptOverride, want)
		}
	}
}

func TestStoreVMSecretsExpected(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := &domain.VM{
		ID: "vm-secrets", Name: "secrets", Tags: []string{"sec"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		SecretsExpected: true, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	if err := s.Create(ctx, vm); err != nil {
		t.Fatal(err)
	}
	check := func(step string, want bool) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		listed, err := s.List(ctx, domain.VMFilter{Tags: []string{"sec"}})
		if err != nil || len(listed) != 1 {
			t.Fatalf("%s: list: %v", step, err)
		}
		if got.SecretsExpected != want || listed[0].SecretsExpected != want {
			t.Fatalf("%s: secrets_expected %v / %v, want %v", step, got.SecretsExpected, listed[0].SecretsExpected, want)
		}
	}
	check("created", true)
	if err := s.SetSecretsExpected(ctx, vm.ID, false); err != nil {
		t.Fatal(err)
	}
	check("cleared", false)
	if err := s.SetSecretsExpected(ctx, vm.ID, true); err != nil {
		t.Fatal(err)
	}
	check("set", true)
}

func TestStoreVMLabels(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	labels := map[string]string{"example.org/item": "wi_x", "team": "build"}
	vm := &domain.VM{
		ID: "vm-labels", Name: "labels", Tags: []string{"lab"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		Labels: labels, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	plain := &domain.VM{
		ID: "vm-plain", Name: "plain", State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	for _, v := range []*domain.VM{vm, plain} {
		if err := s.Create(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		byRef, err := s.Resolve(ctx, vm.Name)
		if err != nil {
			t.Fatal(err)
		}
		tagged, err := s.List(ctx, domain.VMFilter{Tags: []string{"lab"}})
		if err != nil || len(tagged) != 1 {
			t.Fatalf("%s: list by tag: %v", step, err)
		}
		for _, l := range []map[string]string{got.Labels, byRef.Labels, tagged[0].Labels} {
			if !maps.Equal(l, labels) {
				t.Fatalf("%s: labels %v, want %v", step, l, labels)
			}
		}
		all, err := s.List(ctx, domain.VMFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range all {
			if want := map[string]string(nil); v.ID == plain.ID && !maps.Equal(v.Labels, want) {
				t.Fatalf("%s: plain VM labels %v", step, v.Labels)
			} else if v.ID == vm.ID && !maps.Equal(v.Labels, labels) {
				t.Fatalf("%s: listed labels %v", step, v.Labels)
			}
		}
	}
	check("created")
	if err := s.UpdateImage(ctx, vm.ID, "alpine:edge", ""); err != nil {
		t.Fatal(err)
	}
	check("image updated")
}

func TestStoreVMContainerUser(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := &domain.VM{
		ID: "vm-user", Name: "user", Tags: []string{"usr"}, State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		User: "1000:1000", AdditionalGIDs: []uint32{44, 105}, AllowRoot: true, AllowRootReason: "runs systemd",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	plain := &domain.VM{
		ID: "vm-plain-user", Name: "plain-user", State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	for _, v := range []*domain.VM{vm, plain} {
		if err := s.Create(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	same := func(got *domain.VM, want *domain.VM) bool {
		return got.User == want.User && slices.Equal(got.AdditionalGIDs, want.AdditionalGIDs) &&
			got.AllowRoot == want.AllowRoot && got.AllowRootReason == want.AllowRootReason
	}
	check := func(step string) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		byRef, err := s.Resolve(ctx, vm.Name)
		if err != nil {
			t.Fatal(err)
		}
		tagged, err := s.List(ctx, domain.VMFilter{Tags: []string{"usr"}})
		if err != nil || len(tagged) != 1 {
			t.Fatalf("%s: list by tag: %v", step, err)
		}
		for _, v := range []*domain.VM{got, byRef, tagged[0]} {
			if !same(v, vm) {
				t.Fatalf("%s: user %q gids %v root %v %q", step, v.User, v.AdditionalGIDs, v.AllowRoot, v.AllowRootReason)
			}
		}
		all, err := s.List(ctx, domain.VMFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range all {
			if v.ID == plain.ID && !same(v, &domain.VM{}) {
				t.Fatalf("%s: plain VM user %q gids %v root %v", step, v.User, v.AdditionalGIDs, v.AllowRoot)
			} else if v.ID == vm.ID && !same(v, vm) {
				t.Fatalf("%s: listed user %q gids %v", step, v.User, v.AdditionalGIDs)
			}
		}
	}
	check("created")
	if err := s.UpdateImage(ctx, vm.ID, "alpine:edge", ""); err != nil {
		t.Fatal(err)
	}
	check("image updated")
}

func TestStoreSetOwnerIf(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for _, vm := range []*domain.VM{
		{ID: "stopped", Name: "stopped", Owner: "alice", State: domain.VMStateStopped},
		{ID: "running", Name: "running", Owner: "alice", State: domain.VMStateRunning},
		{ID: "unowned", Name: "unowned", State: domain.VMStateStopped},
	} {
		vm.Image, vm.Runtime, vm.CreatedAt = "img", "r", time.Now().UTC()
		vm.RestartPolicy, vm.RestartStrategy = domain.RestartPolicyNone, domain.RestartStrategyBackoff
		if err := s.Create(ctx, vm); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		id, expected, owner string
		want                bool
	}{
		{"stopped", "carol", "bob", false}, // stale
		{"running", "alice", "bob", false}, // running
		{"unowned", "", "bob", true},
		{"stopped", "alice", "bob", true},
		{"stopped", "alice", "dave", false}, // already changed
	} {
		ok, err := s.SetOwnerIf(ctx, tc.id, tc.expected, tc.owner)
		if err != nil || ok != tc.want {
			t.Errorf("%s %q->%q: ok=%v err=%v, want %v", tc.id, tc.expected, tc.owner, ok, err, tc.want)
		}
	}
	for id, want := range map[string]string{"stopped": "bob", "running": "alice", "unowned": "bob"} {
		vm, err := s.Get(ctx, id)
		if err != nil || vm.Owner != want {
			t.Errorf("%s owner = %v (%v), want %q", id, vm, err, want)
		}
	}
}
