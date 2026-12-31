// SPDX-License-Identifier: Apache-2.0

// Package storetest is a conformance suite for the VM, drive, snapshot,
// template and device stores. Every store adapter runs the same RunAll, so
// the adapters cannot drift apart in behaviour (encoding, null handling,
// error mapping) without a test failing.
//
// The suite only knows the domain ports: adapters hand it a factory that
// returns a fresh, empty Store.
package storetest

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Store is the set of ports the suite exercises.
type Store interface {
	domain.VMStore
	domain.DriveStore
	domain.SnapshotStore
	domain.DriveSnapshotStore
	domain.DriveSnapshotScheduleStore
	domain.TemplateStore
	domain.DeviceStore
}

// Factory returns a new, empty store. It registers its own cleanup.
type Factory func(t *testing.T) Store

// now is fixed with sub-second precision, to catch adapters that drop it.
var now = time.Date(2026, 1, 2, 3, 4, 5, 250_000_000, time.UTC)

// RunAll runs every conformance test against stores made by newStore.
func RunAll(t *testing.T, newStore Factory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, Store)
	}{
		{"VMRoundTrip", testVMRoundTrip},
		{"VMLookups", testVMLookups},
		{"VMNotFound", testVMNotFound},
		{"VMDuplicateName", testVMDuplicateName},
		{"VMList", testVMList},
		{"VMDelete", testVMDelete},
		{"VMState", testVMState},
		{"VMMutations", testVMMutations},
		{"VMRestart", testVMRestart},
		{"VMHealth", testVMHealth},
		{"VMImage", testVMImage},
		{"VMTags", testVMTags},
		{"VMDrainAndExit", testVMDrainAndExit},
		{"VMExitCodes", testVMExitCodes},
		{"DriveRoundTrip", testDriveRoundTrip},
		{"DriveMultiAttach", testDriveMultiAttach},
		{"DriveOwnerAndTags", testDriveOwnerAndTags},
		{"DriveErrors", testDriveErrors},
		{"Snapshots", testSnapshots},
		{"DriveSnapshots", testDriveSnapshots},
		{"DriveSnapshotSchedules", testDriveSnapshotSchedules},
		{"DriveSnapshotsOfSchedule", testDriveSnapshotsOfSchedule},
		{"DriveSnapshotTombstones", testDriveSnapshotTombstones},
		{"DriveSnapshotSpace", testDriveSnapshotSpace},
		{"Templates", testTemplates},
		{"Devices", testDevices},
		{"DeviceSharedAttach", testDeviceSharedAttach},
		{"DeviceExclusiveAliases", testDeviceExclusiveAliases},
		{"VMDeviceClasses", testVMDeviceClasses},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.fn(t, newStore(t))
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, what string, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: err = %v, want %v", what, err, target)
	}
}

func newVM(id, name string, tags ...string) *domain.VM {
	return &domain.VM{
		ID: id, Name: name, Tags: tags, NodeID: "node-a", Owner: "owner-a",
		State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "io.containerd.runc.v2",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt: now,
	}
}

func getVM(t *testing.T, s Store, id string) *domain.VM {
	t.Helper()
	vm, err := s.Get(context.Background(), id)
	must(t, err)
	return vm
}

// listVM returns the VM with id as List reports it, so every check sees both
// the single-row and the list scan paths.
func listVM(t *testing.T, s Store, id string) *domain.VM {
	t.Helper()
	all, err := s.List(context.Background(), domain.VMFilter{})
	must(t, err)
	for _, vm := range all {
		if vm.ID == id {
			return vm
		}
	}
	t.Fatalf("List: VM %s missing", id)
	return nil
}

// bothVM returns the VM from Get and from List.
func bothVM(t *testing.T, s Store, id string) []*domain.VM {
	t.Helper()
	return []*domain.VM{getVM(t, s, id), listVM(t, s, id)}
}

func timeEq(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// normalize makes equal instants compare equal under reflect.DeepEqual and
// treats empty and nil collections alike.
func normalize(vm *domain.VM) *domain.VM {
	c := *vm
	c.CreatedAt = c.CreatedAt.UTC()
	for _, p := range []**time.Time{&c.StartedAt, &c.StoppedAt, &c.DrainDeadline} {
		if *p != nil {
			u := (*p).UTC()
			*p = &u
		}
	}
	if len(c.Tags) == 0 {
		c.Tags = nil
	}
	if len(c.Env) == 0 {
		c.Env = nil
	}
	if len(c.Shares) == 0 {
		c.Shares = nil
	}
	if len(c.Labels) == 0 {
		c.Labels = nil
	}
	if len(c.AdditionalGIDs) == 0 {
		c.AdditionalGIDs = nil
	}
	if c.DNSConfig != nil {
		d := *c.DNSConfig
		if len(d.Servers) == 0 {
			d.Servers = nil
		}
		if len(d.Search) == 0 {
			d.Search = nil
		}
		c.DNSConfig = &d
	}
	if c.HealthCheck != nil {
		h := *c.HealthCheck
		if len(h.Command) == 0 {
			h.Command = nil
		}
		if len(h.FailureExitCodes) == 0 {
			h.FailureExitCodes = nil
		}
		c.HealthCheck = &h
	}
	c.Health.LastFailureAt = c.Health.LastFailureAt.UTC()
	return &c
}

func wantVM(t *testing.T, what string, got, want *domain.VM) {
	t.Helper()
	if g, w := normalize(got), normalize(want); !reflect.DeepEqual(g, w) {
		t.Fatalf("%s:\n got %+v\nwant %+v", what, g, w)
	}
}

// --- VMs ---

func richVM(t *testing.T, s Store) *domain.VM {
	t.Helper()
	ctx := context.Background()
	must(t, s.CreateTemplate(ctx, &domain.Template{
		ID: "tpl-rich", Name: "rich", Distro: "rich-os", Script: "true", CreatedAt: now, UpdatedAt: now,
	}))
	vm := newVM("vm-rich", "rich", "agent", "blue")
	vm.RunsAs = "agent-a"
	vm.Creator = "oidc:lead-a"
	vm.Labels = map[string]string{"team": "core", "tier": "gold"}
	vm.User, vm.AdditionalGIDs = "1000:1000", []uint32{44, 993}
	vm.IP, vm.Gateway, vm.NetNSPath = "10.0.0.2", "10.0.0.1", "/run/netns/rich"
	vm.DNSConfig = &domain.DNSConfig{Servers: []string{"10.0.0.1"}, Search: []string{"nexus"}}
	vm.RootSize, vm.Cores, vm.MemoryMiB = 1<<30, 2, 768
	vm.IdleTimeoutSec, vm.MaxDurationSec, vm.StoppedTTLSec, vm.StopGraceSec = 60, 120, 600, 45
	vm.Shell, vm.Init, vm.TemplateID, vm.ScriptOverride = "/bin/bash", true, "tpl-rich", "exec init"
	vm.Env = map[string]string{"A": "1", "QUOTE": `"x"`}
	vm.Shares = []string{"src", "accounts/a"}
	vm.NestedContainers = true
	vm.RestartPolicy, vm.RestartStrategy = domain.RestartPolicyAlways, domain.RestartStrategyFixed
	must(t, s.Create(ctx, vm))
	return vm
}

func testVMRoundTrip(t *testing.T, s Store) {
	vm := richVM(t, s)
	for i, got := range bothVM(t, s, vm.ID) {
		wantVM(t, []string{"Get", "List"}[i], got, vm)
	}

	// A minimal VM reads back with nil pointers and empty collections.
	min := newVM("vm-min", "min")
	must(t, s.Create(context.Background(), min))
	for _, got := range bothVM(t, s, min.ID) {
		wantVM(t, "minimal", got, min)
		if got.DNSConfig != nil || got.HealthCheck != nil || got.LastExitCode != nil ||
			got.StartedAt != nil || got.StoppedAt != nil || got.DrainDeadline != nil {
			t.Fatalf("minimal VM has non-nil optional fields: %+v", got)
		}
	}
}

func testVMLookups(t *testing.T, s Store) {
	ctx := context.Background()
	vm := newVM("vm-1", "one", "x")
	must(t, s.Create(ctx, vm))
	for name, get := range map[string]func() (*domain.VM, error){
		"Get":          func() (*domain.VM, error) { return s.Get(ctx, "vm-1") },
		"GetByName":    func() (*domain.VM, error) { return s.GetByName(ctx, "one") },
		"Resolve id":   func() (*domain.VM, error) { return s.Resolve(ctx, "vm-1") },
		"Resolve name": func() (*domain.VM, error) { return s.Resolve(ctx, "one") },
	} {
		got, err := get()
		must(t, err)
		wantVM(t, name, got, vm)
	}
}

func testVMNotFound(t *testing.T, s Store) {
	ctx := context.Background()
	_, err := s.Get(ctx, "missing")
	wantErr(t, "Get", err, domain.ErrNotFound)
	_, err = s.GetByName(ctx, "missing")
	wantErr(t, "GetByName", err, domain.ErrNotFound)
	_, err = s.Resolve(ctx, "missing")
	wantErr(t, "Resolve", err, domain.ErrNotFound)
}

func testVMDuplicateName(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	wantErr(t, "same name", s.Create(ctx, newVM("vm-2", "one")), domain.ErrAlreadyExists)
	wantErr(t, "same id", s.Create(ctx, newVM("vm-1", "other")), domain.ErrAlreadyExists)
	all, err := s.List(ctx, domain.VMFilter{})
	must(t, err)
	if len(all) != 1 {
		t.Fatalf("List after rejected creates = %d VMs, want 1", len(all))
	}
}

func ids(vms []*domain.VM) []string {
	out := []string{}
	for _, vm := range vms {
		out = append(out, vm.ID)
	}
	slices.Sort(out)
	return out
}

func testVMList(t *testing.T, s Store) {
	ctx := context.Background()
	if all, err := s.List(ctx, domain.VMFilter{}); err != nil || len(all) != 0 {
		t.Fatalf("List on empty store = %v, %v", all, err)
	}
	other := newVM("vm-c", "c", "blue")
	other.NodeID = "node-b"
	for _, vm := range []*domain.VM{newVM("vm-a", "a", "agent", "blue"), newVM("vm-b", "b", "agent"), other} {
		must(t, s.Create(ctx, vm))
	}
	must(t, s.UpdateState(ctx, "vm-b", domain.VMStateRunning, now))
	tests := []struct {
		name   string
		filter domain.VMFilter
		want   []string
	}{
		{"all", domain.VMFilter{}, []string{"vm-a", "vm-b", "vm-c"}},
		{"node", domain.VMFilter{NodeID: "node-b"}, []string{"vm-c"}},
		{"unknown node", domain.VMFilter{NodeID: "node-z"}, []string{}},
		{"one tag", domain.VMFilter{Tags: []string{"agent"}}, []string{"vm-a", "vm-b"}},
		{"every tag", domain.VMFilter{Tags: []string{"agent", "blue"}}, []string{"vm-a"}},
		{"every tag explicit", domain.VMFilter{Tags: []string{"agent", "blue"}, TagMatch: "all"}, []string{"vm-a"}},
		{"any tag", domain.VMFilter{Tags: []string{"agent", "blue"}, TagMatch: "any"}, []string{"vm-a", "vm-b", "vm-c"}},
		{"unknown tag", domain.VMFilter{Tags: []string{"nope"}}, []string{}},
		{"every tag on node", domain.VMFilter{Tags: []string{"blue"}, NodeID: "node-a"}, []string{"vm-a"}},
		{"any tag on node", domain.VMFilter{Tags: []string{"blue"}, TagMatch: "any", NodeID: "node-b"}, []string{"vm-c"}},
	}
	for _, tt := range tests {
		got, err := s.List(ctx, tt.filter)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if !slices.Equal(ids(got), tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, ids(got), tt.want)
		}
	}
	// The state each VM reports through List (the domain filter has no state
	// field, so callers filter on it).
	var running []string
	all, err := s.List(ctx, domain.VMFilter{})
	must(t, err)
	for _, vm := range all {
		if vm.State == domain.VMStateRunning {
			running = append(running, vm.ID)
		}
	}
	if !slices.Equal(running, []string{"vm-b"}) {
		t.Errorf("running VMs = %v, want [vm-b]", running)
	}
}

func testVMDelete(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one", "x")))
	must(t, s.Delete(ctx, "vm-1"))
	_, err := s.Get(ctx, "vm-1")
	wantErr(t, "Get after Delete", err, domain.ErrNotFound)
	// The name and tags are free again.
	must(t, s.Create(ctx, newVM("vm-2", "one")))
	if got := getVM(t, s, "vm-2"); len(got.Tags) != 0 {
		t.Fatalf("tags leaked from deleted VM: %v", got.Tags)
	}
}

func testVMState(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	started := now
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateRunning, started))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.State != domain.VMStateRunning || !timeEq(got.StartedAt, &started) || got.StoppedAt != nil {
			t.Fatalf("running: %+v", got)
		}
	}
	stopped := now.Add(time.Minute)
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateStopped, stopped))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.State != domain.VMStateStopped || !timeEq(got.StartedAt, &started) || !timeEq(got.StoppedAt, &stopped) {
			t.Fatalf("stopped: %+v", got)
		}
	}
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateCreated, now))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.State != domain.VMStateCreated || got.StartedAt != nil || got.StoppedAt != nil {
			t.Fatalf("created: %+v", got)
		}
	}
}

func testVMMutations(t *testing.T, s Store) {
	ctx := context.Background()
	vm := richVM(t, s)
	must(t, s.UpdateRootSize(ctx, vm.ID, 7))
	must(t, s.UpdateShell(ctx, vm.ID, "/bin/ash"))
	must(t, s.UpdateNetwork(ctx, vm.ID, "10.0.0.3", "10.0.0.9", "/run/netns/two"))
	must(t, s.UpdateEnv(ctx, vm.ID, map[string]string{"B": "2"}))
	must(t, s.UpdateShares(ctx, vm.ID, []string{"accounts/b"}))
	must(t, s.UpdateResources(ctx, vm.ID, 6, 1536))
	must(t, s.UpdateStopGrace(ctx, vm.ID, 90))
	must(t, s.UpdateRunsAs(ctx, vm.ID, "agent-b"))
	vm.RootSize, vm.Shell = 7, "/bin/ash"
	vm.IP, vm.Gateway, vm.NetNSPath = "10.0.0.3", "10.0.0.9", "/run/netns/two"
	vm.Env, vm.Shares = map[string]string{"B": "2"}, []string{"accounts/b"}
	vm.Cores, vm.MemoryMiB, vm.StopGraceSec, vm.RunsAs = 6, 1536, 90, "agent-b"
	for _, got := range bothVM(t, s, vm.ID) {
		wantVM(t, "after updates", got, vm)
	}

	// Clearing.
	must(t, s.UpdateEnv(ctx, vm.ID, nil))
	must(t, s.UpdateShares(ctx, vm.ID, nil))
	must(t, s.UpdateResources(ctx, vm.ID, 0, 0))
	must(t, s.UpdateStopGrace(ctx, vm.ID, 0))
	must(t, s.UpdateRunsAs(ctx, vm.ID, ""))
	must(t, s.UpdateNetwork(ctx, vm.ID, "", "", ""))
	vm.Env, vm.Shares = nil, nil
	vm.Cores, vm.MemoryMiB, vm.StopGraceSec, vm.RunsAs = 0, 0, 0, ""
	vm.IP, vm.Gateway, vm.NetNSPath = "", "", ""
	for _, got := range bothVM(t, s, vm.ID) {
		wantVM(t, "after clearing", got, vm)
	}

	// Updates touch only their VM.
	other := newVM("vm-other", "other")
	must(t, s.Create(ctx, other))
	must(t, s.UpdateEnv(ctx, vm.ID, map[string]string{"C": "3"}))
	wantVM(t, "untouched VM", getVM(t, s, other.ID), other)
}

func testVMRestart(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.UpdateRestartPolicy(ctx, "vm-1", domain.RestartPolicyOnBoot, domain.RestartStrategyImmediate))
	must(t, s.UpdateRestartMaxTries(ctx, "vm-1", 5))
	must(t, s.SetRestartTries(ctx, "vm-1", 5, true))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.RestartPolicy != domain.RestartPolicyOnBoot || got.RestartStrategy != domain.RestartStrategyImmediate ||
			got.RestartMaxTries != 5 || got.RestartTries != 5 || !got.RestartGaveUp {
			t.Fatalf("after tries: %+v", got)
		}
	}
	// A new limit clears the count.
	must(t, s.UpdateRestartMaxTries(ctx, "vm-1", 3))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.RestartMaxTries != 3 || got.RestartTries != 0 || got.RestartGaveUp {
			t.Fatalf("after new limit: %+v", got)
		}
	}
	must(t, s.SetRestartTries(ctx, "vm-1", 1, false))
	if got := getVM(t, s, "vm-1"); got.RestartTries != 1 || got.RestartGaveUp {
		t.Fatalf("after one try: %+v", got)
	}
}

func testVMHealth(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	httpCheck := &domain.HealthCheck{
		HTTP: &domain.HTTPHealthCheck{Port: 8080, Path: "/healthz?deep=1"}, IntervalSec: 5, TimeoutSec: 2,
		StartPeriodSec: 10, FailureThreshold: 3, TimeoutThresholdSec: 60, MaxRestarts: 2,
	}
	must(t, s.UpdateHealthCheck(ctx, "vm-1", httpCheck))
	for _, got := range bothVM(t, s, "vm-1") {
		if !reflect.DeepEqual(got.HealthCheck, httpCheck) {
			t.Fatalf("http check = %+v, want %+v", got.HealthCheck, httpCheck)
		}
	}
	cmdCheck := &domain.HealthCheck{Command: []string{"sh", "-c", "test -f /ok"}, FailureExitCodes: []int{1, 2}}
	must(t, s.UpdateHealthCheck(ctx, "vm-1", cmdCheck))
	for _, got := range bothVM(t, s, "vm-1") {
		if !reflect.DeepEqual(got.HealthCheck, cmdCheck) {
			t.Fatalf("command check = %+v, want %+v", got.HealthCheck, cmdCheck)
		}
	}
	observeCheck := &domain.HealthCheck{
		HTTP: &domain.HTTPHealthCheck{Port: 8080, Path: "/"}, IntervalSec: 5, TimeoutSec: 2,
		StartPeriodSec: 10, FailureThreshold: 3, TimeoutThresholdSec: 60, ObserveOnly: true,
	}
	must(t, s.UpdateHealthCheck(ctx, "vm-1", observeCheck))
	for _, got := range bothVM(t, s, "vm-1") {
		if !reflect.DeepEqual(got.HealthCheck, observeCheck) {
			t.Fatalf("observe-only check = %+v, want %+v", got.HealthCheck, observeCheck)
		}
	}
	must(t, s.UpdateHealthCheck(ctx, "vm-1", cmdCheck))

	status := domain.HealthStatus{
		State: domain.HealthStateUnhealthy, Restarts: 2, GaveUp: true,
		LastFailure: "connection refused", LastFailureAt: now, LastError: "", Restarting: true,
	}
	must(t, s.SetHealthStatus(ctx, "vm-1", status))
	for _, got := range bothVM(t, s, "vm-1") {
		h := got.Health
		h.LastFailureAt = h.LastFailureAt.UTC()
		if !reflect.DeepEqual(h, status) {
			t.Fatalf("health = %+v, want %+v", h, status)
		}
	}

	must(t, s.UpdateHealthCheck(ctx, "vm-1", nil))
	must(t, s.SetHealthStatus(ctx, "vm-1", domain.HealthStatus{}))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.HealthCheck != nil || !reflect.DeepEqual(got.Health, domain.HealthStatus{}) {
			t.Fatalf("after clearing: check %+v, health %+v", got.HealthCheck, got.Health)
		}
	}
}

func testVMImage(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateTemplate(ctx, &domain.Template{
		ID: "tpl-1", Name: "custom", Distro: "custom-os", Script: "true", CreatedAt: now, UpdatedAt: now,
	}))
	vm := newVM("vm-1", "one")
	vm.Init = true // CountTemplateRefs counts only VMs with init injection
	must(t, s.Create(ctx, vm))
	must(t, s.UpdateImage(ctx, "vm-1", "debian:13", "tpl-1"))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.Image != "debian:13" || got.TemplateID != "tpl-1" {
			t.Fatalf("after image with template: %+v", got)
		}
	}
	if n, err := s.CountTemplateRefs(ctx, "tpl-1"); err != nil || n != 1 {
		t.Fatalf("CountTemplateRefs = %d, %v; want 1", n, err)
	}
	must(t, s.UpdateImage(ctx, "vm-1", "alpine:edge", ""))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.Image != "alpine:edge" || got.TemplateID != "" {
			t.Fatalf("after image without template: %+v", got)
		}
	}
	if n, err := s.CountTemplateRefs(ctx, "tpl-1"); err != nil || n != 0 {
		t.Fatalf("CountTemplateRefs after clearing = %d, %v; want 0", n, err)
	}

	must(t, s.UpdateImageAndRoot(ctx, "vm-1", "root:1", "tpl-1", true, "systemd"))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.Image != "root:1" || got.TemplateID != "tpl-1" || !got.AllowRoot || got.AllowRootReason != "systemd" {
			t.Fatalf("after image with allow_root: %+v", got)
		}
	}
	must(t, s.UpdateImageAndRoot(ctx, "vm-1", "plain:1", "", false, ""))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.Image != "plain:1" || got.TemplateID != "" || got.AllowRoot || got.AllowRootReason != "" {
			t.Fatalf("after image clearing allow_root: %+v", got)
		}
	}
}

func testVMTags(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one", "a", "b")))
	must(t, s.SetTags(ctx, "vm-1", []string{"c", "d"}))
	for _, got := range bothVM(t, s, "vm-1") {
		tags := slices.Clone(got.Tags)
		slices.Sort(tags)
		if !slices.Equal(tags, []string{"c", "d"}) {
			t.Fatalf("tags after replace = %v", got.Tags)
		}
	}
	if got, err := s.List(ctx, domain.VMFilter{Tags: []string{"a"}}); err != nil || len(got) != 0 {
		t.Fatalf("List by old tag = %v, %v", ids(got), err)
	}
	must(t, s.SetTags(ctx, "vm-1", nil))
	for _, got := range bothVM(t, s, "vm-1") {
		if len(got.Tags) != 0 {
			t.Fatalf("tags after clear = %v", got.Tags)
		}
	}
}

func testVMDrainAndExit(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateRunning, now))
	check := func(step string, deadline *time.Time, hold bool) {
		t.Helper()
		for _, got := range bothVM(t, s, "vm-1") {
			if !timeEq(got.DrainDeadline, deadline) || got.StopHold != hold {
				t.Fatalf("%s: deadline %v hold %v, want %v %v", step, got.DrainDeadline, got.StopHold, deadline, hold)
			}
		}
	}
	check("created", nil, false)
	deadline := now.Add(30*time.Minute + 250*time.Millisecond)
	must(t, s.SetDrain(ctx, "vm-1", &deadline, true))
	check("draining", &deadline, true)
	must(t, s.SetDrain(ctx, "vm-1", nil, true))
	check("deadline cleared, hold kept", nil, true)

	must(t, s.SetDrain(ctx, "vm-1", &deadline, true))
	must(t, s.SetPaused(ctx, "vm-1", true))
	stoppedAt := now.Add(time.Hour)
	code := 137
	must(t, s.RecordExit(ctx, "vm-1", &code, domain.ExitReasonOOMKilled, "killed\nby oom", stoppedAt))
	check("exited", nil, true)
	for _, got := range bothVM(t, s, "vm-1") {
		if got.State != domain.VMStateStopped || !timeEq(got.StoppedAt, &stoppedAt) || got.Paused ||
			got.LastExitCode == nil || *got.LastExitCode != 137 || got.ExitReason != domain.ExitReasonOOMKilled ||
			got.ExitDetail != domain.CleanExitDetail("killed\nby oom") {
			t.Fatalf("after exit: %+v", got)
		}
	}

	must(t, s.ClearExit(ctx, "vm-1"))
	for _, got := range bothVM(t, s, "vm-1") {
		if got.LastExitCode != nil || got.ExitReason != "" || got.ExitDetail != "" ||
			got.State != domain.VMStateStopped || !got.StopHold {
			t.Fatalf("after ClearExit: %+v", got)
		}
	}
	must(t, s.SetDrain(ctx, "vm-1", nil, false))
	check("hold released", nil, false)
}

func testVMExitCodes(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	zero, three := 0, 3
	long := strings.Repeat("x", 2*domain.MaxExitDetail)
	for _, tc := range []struct {
		name   string
		code   *int
		reason string
		detail string
	}{
		{"nil", nil, domain.ExitReasonRuntimeLost, ""},
		{"zero", &zero, domain.ExitReasonExited, ""},
		{"non-zero", &three, domain.ExitReasonCrashed, "shim\tgone"},
		{"long detail", &three, domain.ExitReasonCrashed, long},
	} {
		must(t, s.RecordExit(ctx, "vm-1", tc.code, tc.reason, tc.detail, now))
		for _, got := range bothVM(t, s, "vm-1") {
			if (got.LastExitCode == nil) != (tc.code == nil) ||
				(tc.code != nil && *got.LastExitCode != *tc.code) ||
				got.ExitReason != tc.reason || got.ExitDetail != domain.CleanExitDetail(tc.detail) {
				t.Fatalf("%s: code %v reason %q detail %q", tc.name, got.LastExitCode, got.ExitReason, got.ExitDetail)
			}
			if len(got.ExitDetail) > domain.MaxExitDetail {
				t.Fatalf("%s: detail is %d bytes, max %d", tc.name, len(got.ExitDetail), domain.MaxExitDetail)
			}
		}
	}
}

// --- Drives ---

func normDrive(d *domain.Drive) *domain.Drive {
	c := *d
	c.CreatedAt = c.CreatedAt.UTC()
	if c.TierUpdatedAt != nil {
		u := c.TierUpdatedAt.UTC()
		c.TierUpdatedAt = &u
	}
	if len(c.Attachments) == 0 {
		c.Attachments = nil
	}
	return &c
}

func wantDrive(t *testing.T, what string, got, want *domain.Drive) {
	t.Helper()
	if g, w := normDrive(got), normDrive(want); !reflect.DeepEqual(g, w) {
		t.Fatalf("%s:\n got %+v\nwant %+v", what, g, w)
	}
}

func testDriveRoundTrip(t *testing.T, s Store) {
	ctx := context.Background()
	tierAt := now.Add(time.Second)
	d := &domain.Drive{
		ID: "drv-1", NodeID: "node-a", Owner: "owner-a", Name: "data",
		SizeBytes: 1 << 20, MountPath: "/data", CreatedAt: now,
		Tier: domain.DriveTierCold, PinHot: true, TierUpdatedAt: &tierAt,
	}
	must(t, s.CreateDrive(ctx, d))
	for name, get := range map[string]func() (*domain.Drive, error){
		"GetDrive":          func() (*domain.Drive, error) { return s.GetDrive(ctx, "drv-1") },
		"GetDriveByName":    func() (*domain.Drive, error) { return s.GetDriveByName(ctx, "data") },
		"ResolveDrive id":   func() (*domain.Drive, error) { return s.ResolveDrive(ctx, "drv-1") },
		"ResolveDrive name": func() (*domain.Drive, error) { return s.ResolveDrive(ctx, "data") },
	} {
		got, err := get()
		must(t, err)
		wantDrive(t, name, got, d)
	}
	// An empty tier reads back as hot, with no change time.
	plain := &domain.Drive{ID: "drv-2", Name: "plain", SizeBytes: 1, MountPath: "/p", CreatedAt: now}
	must(t, s.CreateDrive(ctx, plain))
	got, err := s.GetDrive(ctx, "drv-2")
	must(t, err)
	if got.EffectiveTier() != domain.DriveTierHot || got.TierUpdatedAt != nil || got.PinHot {
		t.Fatalf("plain drive: %+v", got)
	}

	all, err := s.ListDrives(ctx)
	must(t, err)
	if len(all) != 2 {
		t.Fatalf("ListDrives = %d drives, want 2", len(all))
	}
	must(t, s.UpdateDriveTier(ctx, "drv-2", domain.DriveTierMigratingToCold, tierAt))
	must(t, s.UpdateDrivePinHot(ctx, "drv-2", true))
	got, err = s.GetDrive(ctx, "drv-2")
	must(t, err)
	if got.Tier != domain.DriveTierMigratingToCold || !timeEq(got.TierUpdatedAt, &tierAt) || !got.PinHot {
		t.Fatalf("after tier update: %+v", got)
	}

	must(t, s.UpdateDriveSize(ctx, "drv-2", 3<<30))
	got, err = s.GetDrive(ctx, "drv-2")
	must(t, err)
	if got.SizeBytes != 3<<30 || !got.PinHot {
		t.Fatalf("after size update: %+v", got)
	}
	wantErr(t, "UpdateDriveSize missing", s.UpdateDriveSize(ctx, "missing", 1), domain.ErrNotFound)

	// Credential custody is off by default and kept once set.
	if got.CredentialProtected || got.CredentialVMID != "" {
		t.Fatalf("custody before marking: %+v", got)
	}
	must(t, s.UpdateDriveCredentialCustody(ctx, "drv-2", true, "vm-9"))
	got, err = s.GetDrive(ctx, "drv-2")
	must(t, err)
	if !got.CredentialProtected || got.CredentialVMID != "vm-9" {
		t.Fatalf("after custody update: %+v", got)
	}
	all, err = s.ListDrives(ctx)
	must(t, err)
	for _, d := range all {
		if d.ID == "drv-2" && !d.CredentialProtected {
			t.Fatalf("ListDrives lost custody: %+v", d)
		}
	}
	if err := s.UpdateDriveCredentialCustody(ctx, "drv-none", true, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("custody update of a missing drive = %v, want ErrNotFound", err)
	}
}

func testDriveOwnerAndTags(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	tagged := &domain.Drive{
		ID: "drv-1", Owner: "owner-a", Tags: []string{"team-a", "ci"}, Name: "tagged",
		SizeBytes: 1, MountPath: "/t", CreatedAt: now, Tier: domain.DriveTierHot,
		Attachments: []domain.DriveAttachment{{VMID: "vm-1"}},
	}
	plain := &domain.Drive{
		ID: "drv-2", Name: "plain", SizeBytes: 1, MountPath: "/p", CreatedAt: now, Tier: domain.DriveTierHot,
	}
	must(t, s.CreateDrive(ctx, tagged))
	must(t, s.CreateDrive(ctx, plain))

	// check compares both drives as read back through every lookup.
	check := func(when string) {
		t.Helper()
		for _, want := range []*domain.Drive{tagged, plain} {
			got, err := s.GetDrive(ctx, want.ID)
			must(t, err)
			wantDrive(t, when+": GetDrive "+want.ID, got, want)
			got, err = s.ResolveDrive(ctx, want.Name)
			must(t, err)
			wantDrive(t, when+": ResolveDrive "+want.Name, got, want)
		}
		all, err := s.ListDrives(ctx)
		must(t, err)
		if len(all) != 2 {
			t.Fatalf("%s: ListDrives = %d drives, want 2", when, len(all))
		}
		for _, got := range all {
			want := plain
			if got.ID == tagged.ID {
				want = tagged
			}
			wantDrive(t, when+": ListDrives "+got.ID, got, want)
		}
		byVM, err := s.GetDrivesByVM(ctx, "vm-1")
		must(t, err)
		if len(byVM) != 1 {
			t.Fatalf("%s: GetDrivesByVM = %d drives, want 1", when, len(byVM))
		}
		wantDrive(t, when+": GetDrivesByVM", byVM[0], tagged)
	}
	check("after create")

	tagged.Owner, tagged.Tags = "owner-b", []string{"team-b"}
	must(t, s.UpdateDriveOwner(ctx, tagged.ID, tagged.Owner, tagged.Tags))
	plain.Owner, plain.Tags = "owner-c", []string{"team-c"}
	must(t, s.UpdateDriveOwner(ctx, plain.ID, plain.Owner, plain.Tags))
	check("after update")

	// An empty tag list and nil both clear the tags, reading back as nil.
	tagged.Tags, plain.Tags = nil, nil
	must(t, s.UpdateDriveOwner(ctx, tagged.ID, tagged.Owner, []string{}))
	must(t, s.UpdateDriveOwner(ctx, plain.ID, plain.Owner, nil))
	check("after clearing tags")

	wantErr(t, "UpdateDriveOwner missing", s.UpdateDriveOwner(ctx, "missing", "owner-a", nil), domain.ErrNotFound)
}

func attachments(t *testing.T, s Store, driveID string) []domain.DriveAttachment {
	t.Helper()
	d, err := s.GetDrive(context.Background(), driveID)
	must(t, err)
	return d.Attachments
}

func wantAttachments(t *testing.T, s Store, driveID string, want ...domain.DriveAttachment) {
	t.Helper()
	got := attachments(t, s, driveID)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attachments = %+v, want %+v", got, want)
	}
}

func testDriveMultiAttach(t *testing.T, s Store) {
	ctx := context.Background()
	for _, id := range []string{"vm-1", "vm-2", "vm-3"} {
		must(t, s.Create(ctx, newVM(id, "name-"+id)))
	}
	must(t, s.CreateDrive(ctx, &domain.Drive{ID: "drv-1", Name: "shared", SizeBytes: 1, MountPath: "/s", CreatedAt: now}))

	// Readers.
	must(t, s.AttachDrive(ctx, "drv-1", "vm-2", true))
	must(t, s.AttachDrive(ctx, "drv-1", "vm-3", true))
	wantAttachments(t, s, "drv-1",
		domain.DriveAttachment{VMID: "vm-2", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-3", ReadOnly: true})

	// One writer beside them.
	must(t, s.AttachDrive(ctx, "drv-1", "vm-1", false))
	wantAttachments(t, s, "drv-1",
		domain.DriveAttachment{VMID: "vm-1"},
		domain.DriveAttachment{VMID: "vm-2", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-3", ReadOnly: true})

	byVM, err := s.GetDrivesByVM(ctx, "vm-3")
	must(t, err)
	if len(byVM) != 1 || len(byVM[0].Attachments) != 3 || !byVM[0].ReadOnlyFor("vm-3") || byVM[0].ReadOnlyFor("vm-1") {
		t.Fatalf("GetDrivesByVM(vm-3) = %+v", byVM)
	}
	if w, ok := byVM[0].Writer(); !ok || w.VMID != "vm-1" {
		t.Fatalf("writer = %+v, %v", w, ok)
	}

	// A second writer is refused, and so is a second attachment of one VM.
	must(t, s.DetachDrive(ctx, "drv-1", "vm-2"))
	wantErr(t, "second writer", s.AttachDrive(ctx, "drv-1", "vm-2", false), domain.ErrDriveAttached)
	wantErr(t, "same VM twice", s.AttachDrive(ctx, "drv-1", "vm-3", true), domain.ErrValidation)
	wantAttachments(t, s, "drv-1",
		domain.DriveAttachment{VMID: "vm-1"},
		domain.DriveAttachment{VMID: "vm-3", ReadOnly: true})

	// Detaching one VM leaves the others; the writer slot then frees up.
	must(t, s.DetachDrive(ctx, "drv-1", "vm-1"))
	wantAttachments(t, s, "drv-1", domain.DriveAttachment{VMID: "vm-3", ReadOnly: true})
	must(t, s.AttachDrive(ctx, "drv-1", "vm-2", false))
	must(t, s.DetachAllDrives(ctx, "vm-2"))
	wantAttachments(t, s, "drv-1", domain.DriveAttachment{VMID: "vm-3", ReadOnly: true})

	// Deleting a VM drops only its attachment.
	must(t, s.AttachDrive(ctx, "drv-1", "vm-1", true))
	must(t, s.Delete(ctx, "vm-3"))
	wantAttachments(t, s, "drv-1", domain.DriveAttachment{VMID: "vm-1", ReadOnly: true})
	if byVM, err := s.GetDrivesByVM(ctx, "vm-3"); err != nil || len(byVM) != 0 {
		t.Fatalf("GetDrivesByVM(deleted VM) = %+v, %v", byVM, err)
	}

	// Attachments given at create are stored with the drive.
	must(t, s.CreateDrive(ctx, &domain.Drive{
		ID: "drv-2", Name: "pre", SizeBytes: 1, MountPath: "/p", CreatedAt: now,
		Attachments: []domain.DriveAttachment{{VMID: "vm-1", ReadOnly: true}, {VMID: "vm-2"}},
	}))
	wantAttachments(t, s, "drv-2",
		domain.DriveAttachment{VMID: "vm-1", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-2"})

	must(t, s.DeleteDrive(ctx, "drv-1"))
	_, err = s.GetDrive(ctx, "drv-1")
	wantErr(t, "GetDrive after delete", err, domain.ErrNotFound)
	byVM, err = s.GetDrivesByVM(ctx, "vm-1")
	must(t, err)
	if len(byVM) != 1 || byVM[0].ID != "drv-2" {
		t.Fatalf("GetDrivesByVM(vm-1) after delete = %+v", byVM)
	}
}

func testDriveErrors(t *testing.T, s Store) {
	ctx := context.Background()
	_, err := s.GetDrive(ctx, "missing")
	wantErr(t, "GetDrive", err, domain.ErrNotFound)
	_, err = s.GetDriveByName(ctx, "missing")
	wantErr(t, "GetDriveByName", err, domain.ErrNotFound)
	_, err = s.ResolveDrive(ctx, "missing")
	wantErr(t, "ResolveDrive", err, domain.ErrNotFound)

	must(t, s.CreateDrive(ctx, &domain.Drive{ID: "drv-1", Name: "data", SizeBytes: 1, MountPath: "/d", CreatedAt: now}))
	wantErr(t, "same name",
		s.CreateDrive(ctx, &domain.Drive{ID: "drv-2", Name: "data", SizeBytes: 1, MountPath: "/d", CreatedAt: now}),
		domain.ErrAlreadyExists)
	wantErr(t, "same id",
		s.CreateDrive(ctx, &domain.Drive{ID: "drv-1", Name: "other", SizeBytes: 1, MountPath: "/d", CreatedAt: now}),
		domain.ErrAlreadyExists)
	if all, err := s.ListDrives(ctx); err != nil || len(all) != 1 {
		t.Fatalf("ListDrives after rejected creates = %d, %v", len(all), err)
	}

	// A failed attachment at create leaves no drive behind.
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.Create(ctx, newVM("vm-2", "two")))
	err = s.CreateDrive(ctx, &domain.Drive{
		ID: "drv-3", Name: "two-writers", SizeBytes: 1, MountPath: "/w", CreatedAt: now,
		Attachments: []domain.DriveAttachment{{VMID: "vm-1"}, {VMID: "vm-2"}},
	})
	wantErr(t, "create with two writers", err, domain.ErrDriveAttached)
	_, err = s.GetDrive(ctx, "drv-3")
	wantErr(t, "half-made drive", err, domain.ErrNotFound)
}

// --- Snapshots ---

func testSnapshots(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.Create(ctx, newVM("vm-2", "two")))
	if all, err := s.ListSnapshots(ctx, "vm-1"); err != nil || len(all) != 0 {
		t.Fatalf("ListSnapshots on new VM = %v, %v", all, err)
	}
	snap := &domain.Snapshot{ID: "snap-1", VMID: "vm-1", Name: "before", CreatedAt: now}
	must(t, s.CreateSnapshot(ctx, snap))
	for name, get := range map[string]func() (*domain.Snapshot, error){
		"GetSnapshot":       func() (*domain.Snapshot, error) { return s.GetSnapshot(ctx, "snap-1") },
		"GetSnapshotByName": func() (*domain.Snapshot, error) { return s.GetSnapshotByName(ctx, "vm-1", "before") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt = got.CreatedAt.UTC()
		if !reflect.DeepEqual(got, snap) {
			t.Fatalf("%s:\n got %+v\nwant %+v", name, got, snap)
		}
	}

	// Names are unique per VM only.
	wantErr(t, "same name on same VM",
		s.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-2", VMID: "vm-1", Name: "before", CreatedAt: now}),
		domain.ErrAlreadyExists)
	must(t, s.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-3", VMID: "vm-2", Name: "before", CreatedAt: now}))
	must(t, s.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-4", VMID: "vm-1", Name: "after", CreatedAt: now.Add(time.Second)}))

	all, err := s.ListSnapshots(ctx, "vm-1")
	must(t, err)
	var got []string
	for _, sn := range all {
		got = append(got, sn.ID)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"snap-1", "snap-4"}) {
		t.Fatalf("ListSnapshots(vm-1) = %v", got)
	}

	_, err = s.GetSnapshot(ctx, "missing")
	wantErr(t, "GetSnapshot", err, domain.ErrNotFound)
	_, err = s.GetSnapshotByName(ctx, "vm-2", "after")
	wantErr(t, "GetSnapshotByName other VM", err, domain.ErrNotFound)

	must(t, s.DeleteSnapshot(ctx, "snap-1"))
	_, err = s.GetSnapshot(ctx, "snap-1")
	wantErr(t, "GetSnapshot after delete", err, domain.ErrNotFound)
	must(t, s.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-5", VMID: "vm-1", Name: "before", CreatedAt: now}))
}

// --- Templates ---

func testTemplates(t *testing.T, s Store) {
	ctx := context.Background()
	seeded, err := s.ListTemplates(ctx)
	must(t, err)
	tpl := &domain.Template{ID: "tpl-1", Name: "custom", Distro: "custom-os", Script: "exec init", CreatedAt: now, UpdatedAt: now}
	must(t, s.CreateTemplate(ctx, tpl))
	for name, get := range map[string]func() (*domain.Template, error){
		"GetTemplate":          func() (*domain.Template, error) { return s.GetTemplate(ctx, "tpl-1") },
		"GetTemplateByName":    func() (*domain.Template, error) { return s.GetTemplateByName(ctx, "custom") },
		"GetTemplateByDistro":  func() (*domain.Template, error) { return s.GetTemplateByDistro(ctx, "custom-os") },
		"ResolveTemplate id":   func() (*domain.Template, error) { return s.ResolveTemplate(ctx, "tpl-1") },
		"ResolveTemplate name": func() (*domain.Template, error) { return s.ResolveTemplate(ctx, "custom") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt, got.UpdatedAt = got.CreatedAt.UTC(), got.UpdatedAt.UTC()
		if !reflect.DeepEqual(got, tpl) {
			t.Fatalf("%s:\n got %+v\nwant %+v", name, got, tpl)
		}
	}

	wantErr(t, "same name",
		s.CreateTemplate(ctx, &domain.Template{ID: "tpl-2", Name: "custom", Distro: "x-os", Script: "true", CreatedAt: now, UpdatedAt: now}),
		domain.ErrAlreadyExists)
	wantErr(t, "same id",
		s.CreateTemplate(ctx, &domain.Template{ID: "tpl-1", Name: "fresh", Distro: "y-os", Script: "true", CreatedAt: now, UpdatedAt: now}),
		domain.ErrAlreadyExists)

	must(t, s.UpdateTemplate(ctx, "tpl-1", "renamed", "other-os", "true"))
	got, err := s.GetTemplate(ctx, "tpl-1")
	must(t, err)
	if got.Name != "renamed" || got.Distro != "other-os" || got.Script != "true" || got.UpdatedAt.Before(now) {
		t.Fatalf("after update: %+v", got)
	}
	_, err = s.GetTemplateByName(ctx, "custom")
	wantErr(t, "old name", err, domain.ErrNotFound)

	all, err := s.ListTemplates(ctx)
	must(t, err)
	if len(all) != len(seeded)+1 {
		t.Fatalf("ListTemplates = %d, want %d", len(all), len(seeded)+1)
	}

	vm := newVM("vm-1", "one")
	vm.Init = true
	must(t, s.Create(ctx, vm))
	must(t, s.UpdateImage(ctx, "vm-1", "x", "tpl-1"))
	if n, err := s.CountTemplateRefs(ctx, "tpl-1"); err != nil || n != 1 {
		t.Fatalf("CountTemplateRefs = %d, %v", n, err)
	}
	if n, err := s.CountTemplateRefs(ctx, "missing"); err != nil || n != 0 {
		t.Fatalf("CountTemplateRefs(missing) = %d, %v", n, err)
	}
	must(t, s.UpdateImage(ctx, "vm-1", "x", ""))

	for name, get := range map[string]func() (*domain.Template, error){
		"GetTemplate":         func() (*domain.Template, error) { return s.GetTemplate(ctx, "missing") },
		"GetTemplateByName":   func() (*domain.Template, error) { return s.GetTemplateByName(ctx, "missing") },
		"GetTemplateByDistro": func() (*domain.Template, error) { return s.GetTemplateByDistro(ctx, "missing") },
		"ResolveTemplate":     func() (*domain.Template, error) { return s.ResolveTemplate(ctx, "missing") },
	} {
		_, err := get()
		wantErr(t, name, err, domain.ErrNotFound)
	}

	must(t, s.DeleteTemplate(ctx, "tpl-1"))
	_, err = s.GetTemplate(ctx, "tpl-1")
	wantErr(t, "GetTemplate after delete", err, domain.ErrNotFound)
}

// --- Devices ---

func testDevices(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	d := &domain.Device{
		ID: "dev-1", Name: "gpu", HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128",
		Permissions: "rw", GID: 44, CreatedAt: now,
	}
	must(t, s.CreateDevice(ctx, d))
	for name, get := range map[string]func() (*domain.Device, error){
		"GetDevice":          func() (*domain.Device, error) { return s.GetDevice(ctx, "dev-1") },
		"GetDeviceByName":    func() (*domain.Device, error) { return s.GetDeviceByName(ctx, "gpu") },
		"ResolveDevice id":   func() (*domain.Device, error) { return s.ResolveDevice(ctx, "dev-1") },
		"ResolveDevice name": func() (*domain.Device, error) { return s.ResolveDevice(ctx, "gpu") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt = got.CreatedAt.UTC()
		if !reflect.DeepEqual(got, d) {
			t.Fatalf("%s:\n got %+v\nwant %+v", name, got, d)
		}
	}
	count := func(want int) {
		t.Helper()
		got, err := s.GetDevicesByVM(ctx, "vm-1")
		must(t, err)
		if len(got) != want {
			t.Fatalf("GetDevicesByVM = %d devices, want %d", len(got), want)
		}
	}
	must(t, s.AttachDevice(ctx, "dev-1", "vm-1"))
	count(1)
	got, err := s.GetDevice(ctx, "dev-1")
	must(t, err)
	if got.VMID != "vm-1" || !reflect.DeepEqual(got.VMIDs, []string{"vm-1"}) {
		t.Fatalf("attached device VMID = %q, VMIDs = %v", got.VMID, got.VMIDs)
	}
	must(t, s.DetachDevice(ctx, "dev-1"))
	count(0)
	must(t, s.AttachDevice(ctx, "dev-1", "vm-1"))
	must(t, s.DetachAllDevices(ctx, "vm-1"))
	count(0)

	all, err := s.ListDevices(ctx)
	must(t, err)
	if len(all) != 1 {
		t.Fatalf("ListDevices = %+v", all)
	}
	_, err = s.GetDevice(ctx, "missing")
	wantErr(t, "GetDevice", err, domain.ErrNotFound)
	must(t, s.DeleteDevice(ctx, "dev-1"))
	_, err = s.GetDevice(ctx, "dev-1")
	wantErr(t, "GetDevice after delete", err, domain.ErrNotFound)
}

// testDeviceSharedAttach: a shared mapping attaches to many VMs; detaching from
// one VM keeps the others; deleting a VM's attachments releases only its own.
func testDeviceSharedAttach(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.Create(ctx, newVM("vm-2", "two")))
	must(t, s.CreateDevice(ctx, &domain.Device{
		ID: "dev-s", Name: "render", HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128",
		Permissions: "rw", Class: domain.DeviceClassGPU, Shared: true, PhysicalKey: "char:226:128", CreatedAt: now,
	}))
	must(t, s.AttachDevice(ctx, "dev-s", "vm-1"))
	must(t, s.AttachDevice(ctx, "dev-s", "vm-2"))
	must(t, s.AttachDevice(ctx, "dev-s", "vm-2")) // idempotent
	got, err := s.GetDevice(ctx, "dev-s")
	must(t, err)
	if !reflect.DeepEqual(got.VMIDs, []string{"vm-1", "vm-2"}) || !got.Shared || got.Class != domain.DeviceClassGPU || got.PhysicalKey != "char:226:128" {
		t.Fatalf("shared device = %+v", got)
	}
	must(t, s.DetachDeviceFromVM(ctx, "dev-s", "vm-1"))
	if got, err = s.GetDevice(ctx, "dev-s"); err != nil || !reflect.DeepEqual(got.VMIDs, []string{"vm-2"}) || got.VMID != "vm-2" {
		t.Fatalf("after detach from vm-1: %+v, %v", got, err)
	}
	must(t, s.DetachAllDevices(ctx, "vm-2"))
	if got, err = s.GetDevice(ctx, "dev-s"); err != nil || len(got.VMIDs) != 0 || got.VMID != "" {
		t.Fatalf("after detach all: %+v, %v", got, err)
	}
}

// testDeviceExclusiveAliases: two mappings aliasing one physical device can't
// double-book it when either is exclusive, whatever their IDs and paths.
func testDeviceExclusiveAliases(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.Create(ctx, newVM("vm-1", "one")))
	must(t, s.Create(ctx, newVM("vm-2", "two")))
	for _, d := range []*domain.Device{
		{ID: "dev-a", Name: "npu-a", HostPath: "/dev/accel/accel0", PhysicalKey: "char:261:0"},
		{ID: "dev-b", Name: "npu-b", HostPath: "/dev/char/261:0", PhysicalKey: "char:261:0"},
		{ID: "dev-c", Name: "npu-c", HostPath: "/dev/char/261:0", PhysicalKey: "char:261:0", Shared: true},
	} {
		d.ContainerPath, d.Permissions, d.Class, d.CreatedAt = "/dev/accel/accel0", "rw", domain.DeviceClassNPU, now
		must(t, s.CreateDevice(ctx, d))
	}
	must(t, s.AttachDevice(ctx, "dev-a", "vm-1"))
	wantErr(t, "exclusive alias on another VM", s.AttachDevice(ctx, "dev-b", "vm-2"), domain.ErrDeviceAttached)
	wantErr(t, "shared alias of an exclusive hold", s.AttachDevice(ctx, "dev-c", "vm-2"), domain.ErrDeviceAttached)
	// The same VM may hold its own device through another alias.
	must(t, s.AttachDevice(ctx, "dev-b", "vm-1"))
	must(t, s.DetachAllDevices(ctx, "vm-1"))
	must(t, s.AttachDevice(ctx, "dev-c", "vm-1"))
	wantErr(t, "exclusive mapping of a shared hold", s.AttachDevice(ctx, "dev-a", "vm-2"), domain.ErrDeviceAttached)
	if got, err := s.GetDevicesByVM(ctx, "vm-2"); err != nil || len(got) != 0 {
		t.Fatalf("vm-2 devices = %+v, %v", got, err)
	}
	// A device created already attached is refused, and not left behind, on conflict.
	err := s.CreateDevice(ctx, &domain.Device{ID: "dev-d", Name: "npu-d", HostPath: "/dev/accel/accel0", ContainerPath: "/x",
		Permissions: "rw", PhysicalKey: "char:261:0", VMID: "vm-2", CreatedAt: now})
	wantErr(t, "create attached on conflict", err, domain.ErrDeviceAttached)
	_, err = s.GetDevice(ctx, "dev-d")
	wantErr(t, "conflicting device left behind", err, domain.ErrNotFound)
}

// testVMDeviceClasses: a VM's device classes persist on create and on set.
func testVMDeviceClasses(t *testing.T, s Store) {
	ctx := context.Background()
	vm := newVM("vm-1", "one")
	vm.DeviceClasses = []domain.DeviceClass{domain.DeviceClassGPU, domain.DeviceClassRDMA}
	must(t, s.Create(ctx, vm))
	for _, got := range bothVM(t, s, "vm-1") {
		if !reflect.DeepEqual(got.DeviceClasses, vm.DeviceClasses) {
			t.Fatalf("device classes = %v, want %v", got.DeviceClasses, vm.DeviceClasses)
		}
	}
	must(t, s.SetVMDeviceClasses(ctx, "vm-1", []domain.DeviceClass{domain.DeviceClassNPU}))
	if got := getVM(t, s, "vm-1"); !reflect.DeepEqual(got.DeviceClasses, []domain.DeviceClass{domain.DeviceClassNPU}) {
		t.Fatalf("after set: %v", got.DeviceClasses)
	}
	must(t, s.SetVMDeviceClasses(ctx, "vm-1", nil))
	if got := getVM(t, s, "vm-1"); len(got.DeviceClasses) != 0 {
		t.Fatalf("after clear: %v", got.DeviceClasses)
	}
}
