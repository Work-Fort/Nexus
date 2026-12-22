// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// testDSN returns a DSN whose search_path is a fresh schema that is dropped
// when the test ends. It skips when NEXUS_DB is not a PostgreSQL URL, unless
// REQUIRE_POSTGRES is set, in which case it fails.
func testDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("NEXUS_DB")
	if !strings.HasPrefix(base, "postgres://") && !strings.HasPrefix(base, "postgresql://") {
		if os.Getenv("REQUIRE_POSTGRES") != "" {
			t.Fatal("REQUIRE_POSTGRES is set but NEXUS_DB is not a postgres:// URL")
		}
		t.Skip("NEXUS_DB is not a postgres:// URL")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("NEXUS_DB is not a valid URL") // the error would include the password
	}

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { admin.Close() })
	schema := "nexus_test_" + strings.ToLower(nxid.New())
	if _, err := admin.Exec(`CREATE SCHEMA "` + schema + `"`); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA "` + schema + `" CASCADE`); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})

	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func open(t *testing.T, dsn string) infra.Store {
	t.Helper()
	s, err := infra.Open(dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openTestStore(t *testing.T) infra.Store {
	t.Helper()
	return open(t, testDSN(t))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantNotFound(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func testVM(id, name string, tags ...string) *domain.VM {
	return &domain.VM{
		ID: id, Name: name, Tags: tags, NodeID: "node-a", Owner: "owner-a",
		State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "io.containerd.runc.v2",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		CreatedAt: now,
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

func TestMigrationsAreRepeatable(t *testing.T) {
	dsn := testDSN(t)
	first := open(t, dsn)
	seeded, err := first.ListTemplates(context.Background())
	must(t, err)
	if len(seeded) == 0 {
		t.Fatal("no templates seeded")
	}
	again, err := open(t, dsn).ListTemplates(context.Background())
	must(t, err)
	if len(again) != len(seeded) {
		t.Fatalf("templates after reopen = %d, want %d", len(again), len(seeded))
	}
}

func TestVMStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	vm := testVM("vm-1", "one", "agent", "blue")
	vm.IP, vm.Gateway, vm.NetNSPath, vm.NetworkID = "10.0.0.2", "10.0.0.1", "/run/netns/one", "net-1"
	vm.DNSConfig = &domain.DNSConfig{Servers: []string{"10.0.0.1"}, Search: []string{"nexus"}}
	vm.RootSize, vm.Cores, vm.MemoryMiB = 1<<30, 2, 768
	vm.IdleTimeoutSec, vm.MaxDurationSec, vm.StoppedTTLSec = 60, 120, 600
	vm.StopGraceSec = 1800
	vm.Shell, vm.Init, vm.TemplateID, vm.ScriptOverride = "/bin/bash", true, "tpl-1", "exec init"
	vm.Env = map[string]string{"A": "1"}
	vm.Shares = []string{"src"}
	must(t, s.CreateTemplate(ctx, &domain.Template{
		ID: "tpl-1", Name: "custom", Distro: "custom-os", Script: "true", CreatedAt: now, UpdatedAt: now,
	}))
	must(t, s.Create(ctx, vm))

	for name, get := range map[string]func() (*domain.VM, error){
		"Get":          func() (*domain.VM, error) { return s.Get(ctx, "vm-1") },
		"GetByName":    func() (*domain.VM, error) { return s.GetByName(ctx, "one") },
		"Resolve id":   func() (*domain.VM, error) { return s.Resolve(ctx, "vm-1") },
		"Resolve name": func() (*domain.VM, error) { return s.Resolve(ctx, "one") },
	} {
		got, err := get()
		must(t, err)
		if !got.CreatedAt.Equal(vm.CreatedAt) {
			t.Errorf("%s: created_at = %v", name, got.CreatedAt)
		}
		got.CreatedAt = vm.CreatedAt // same instant, possibly another zone
		if !reflect.DeepEqual(got, vm) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, vm)
		}
	}
	if got, err := s.CountTemplateRefs(ctx, "tpl-1"); err != nil || got != 1 {
		t.Fatalf("CountTemplateRefs = %d, %v", got, err)
	}
	if got, err := s.CountVMsInNetwork(ctx, "net-1"); err != nil || got != 1 {
		t.Fatalf("CountVMsInNetwork = %d, %v", got, err)
	}

	get := func() *domain.VM {
		t.Helper()
		got, err := s.Get(ctx, "vm-1")
		must(t, err)
		return got
	}
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateRunning, now))
	if got := get(); got.State != domain.VMStateRunning || got.StartedAt == nil || !got.StartedAt.Equal(now) {
		t.Fatalf("running: %+v", got)
	}
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateStopped, now))
	if got := get(); got.State != domain.VMStateStopped || got.StoppedAt == nil {
		t.Fatalf("stopped: %+v", got)
	}
	must(t, s.UpdateState(ctx, "vm-1", domain.VMStateCreated, now))
	if got := get(); got.StartedAt != nil || got.StoppedAt != nil {
		t.Fatalf("created: %+v", got)
	}

	must(t, s.UpdateRootSize(ctx, "vm-1", 7))
	must(t, s.UpdateRestartPolicy(ctx, "vm-1", domain.RestartPolicyAlways, domain.RestartStrategyImmediate))
	must(t, s.UpdateShell(ctx, "vm-1", "/bin/ash"))
	must(t, s.UpdateNetwork(ctx, "vm-1", "10.0.0.3", "10.0.0.9", "/run/netns/two"))
	must(t, s.UpdateEnv(ctx, "vm-1", nil))
	must(t, s.UpdateShares(ctx, "vm-1", []string{"accounts/a", "src"}))
	must(t, s.UpdateImage(ctx, "vm-1", "alpine:edge", ""))
	must(t, s.UpdateResources(ctx, "vm-1", 6, 1536))
	must(t, s.SetTags(ctx, "vm-1", []string{"red"}))
	got := get()
	if got.RootSize != 7 || got.RestartPolicy != domain.RestartPolicyAlways ||
		got.RestartStrategy != domain.RestartStrategyImmediate || got.Shell != "/bin/ash" ||
		got.IP != "10.0.0.3" || got.Gateway != "10.0.0.9" || got.NetNSPath != "/run/netns/two" ||
		len(got.Env) != 0 || !slices.Equal(got.Shares, []string{"accounts/a", "src"}) || got.Image != "alpine:edge" || got.Cores != 6 || got.MemoryMiB != 1536 || !slices.Equal(got.Tags, []string{"red"}) {
		t.Fatalf("after updates: %+v", got)
	}
	must(t, s.UpdateShares(ctx, "vm-1", nil))
	if got := get(); len(got.Shares) != 0 {
		t.Fatalf("shares after clearing = %v", got.Shares)
	}

	must(t, s.Delete(ctx, "vm-1"))
	_, err := s.Get(ctx, "vm-1")
	wantNotFound(t, err)
}

func TestVMExitMetadata(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := testVM("vm-exit", "exit")
	vm.StoppedTTLSec = 300
	must(t, s.Create(ctx, vm))
	must(t, s.UpdateState(ctx, vm.ID, domain.VMStateRunning, now))

	stoppedAt := now.Add(time.Minute)
	code := 3
	must(t, s.RecordExit(ctx, vm.ID, &code, domain.ExitReasonCrashed, "shim\ngone "+strings.Repeat("x", 600), stoppedAt))
	got, err := s.Get(ctx, vm.ID)
	must(t, err)
	if got.State != domain.VMStateStopped || got.StoppedAt == nil || !got.StoppedAt.Equal(stoppedAt) ||
		got.LastExitCode == nil || *got.LastExitCode != 3 || got.ExitReason != domain.ExitReasonCrashed || got.StoppedTTLSec != 300 ||
		!strings.HasPrefix(got.ExitDetail, "shim gone xxx") || len(got.ExitDetail) != domain.MaxExitDetail {
		t.Fatalf("after crash: %+v", got)
	}
	listed, err := s.List(ctx, domain.VMFilter{})
	must(t, err)
	if len(listed) != 1 || listed[0].ExitDetail != got.ExitDetail || listed[0].LastExitCode == nil || *listed[0].LastExitCode != 3 || listed[0].ExitReason != domain.ExitReasonCrashed {
		t.Fatalf("list after crash: %+v", listed)
	}

	must(t, s.ClearExit(ctx, vm.ID))
	got, err = s.Get(ctx, vm.ID)
	must(t, err)
	if got.LastExitCode != nil || got.ExitReason != "" || got.ExitDetail != "" {
		t.Fatalf("after clear: %+v", got)
	}

	must(t, s.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", stoppedAt))
	got, err = s.Get(ctx, vm.ID)
	must(t, err)
	if got.LastExitCode != nil || got.ExitReason != domain.ExitReasonStopped || got.State != domain.VMStateStopped {
		t.Fatalf("after stop: %+v", got)
	}
}

func TestVMStopGraceAndDrain(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := testVM("vm-drain", "drain", "blue")
	vm.StopGraceSec = 60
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

func TestVMListFilters(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	other := testVM("vm-c", "c", "blue")
	other.NodeID = "node-b"
	for _, vm := range []*domain.VM{testVM("vm-a", "a", "agent", "blue"), testVM("vm-b", "b", "agent"), other} {
		must(t, s.Create(ctx, vm))
	}
	tests := []struct {
		name   string
		filter domain.VMFilter
		want   []string
	}{
		{"all", domain.VMFilter{}, []string{"vm-a", "vm-b", "vm-c"}},
		{"node", domain.VMFilter{NodeID: "node-b"}, []string{"vm-c"}},
		{"every tag", domain.VMFilter{Tags: []string{"agent", "blue"}}, []string{"vm-a"}},
		{"any tag", domain.VMFilter{Tags: []string{"agent", "blue"}, TagMatch: "any"}, []string{"vm-a", "vm-b", "vm-c"}},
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
}

func TestDriveStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must(t, s.Create(ctx, testVM("vm-1", "one")))
	d := &domain.Drive{
		ID: "drv-1", NodeID: "node-a", Owner: "owner-a", Name: "secrets",
		SizeBytes: 1 << 20, MountPath: "/run/secrets", CreatedAt: now,
		Tier: domain.DriveTierHot,
	}
	must(t, s.CreateDrive(ctx, d))

	for name, get := range map[string]func() (*domain.Drive, error){
		"GetDrive":       func() (*domain.Drive, error) { return s.GetDrive(ctx, "drv-1") },
		"GetDriveByName": func() (*domain.Drive, error) { return s.GetDriveByName(ctx, "secrets") },
		"ResolveDrive":   func() (*domain.Drive, error) { return s.ResolveDrive(ctx, "secrets") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt = got.CreatedAt.UTC()
		if !reflect.DeepEqual(got, d) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, d)
		}
	}

	assertAttachments := func(want ...domain.DriveAttachment) {
		t.Helper()
		got, err := s.GetDrive(ctx, "drv-1")
		must(t, err)
		if !reflect.DeepEqual(got.Attachments, want) && (len(want) > 0 || len(got.Attachments) > 0) {
			t.Fatalf("attachments = %+v, want %+v", got.Attachments, want)
		}
	}
	for _, detach := range []func() error{
		func() error { return s.DetachDrive(ctx, "drv-1", "vm-1") },
		func() error { return s.DetachAllDrives(ctx, "vm-1") },
	} {
		must(t, s.AttachDrive(ctx, "drv-1", "vm-1", true))
		assertAttachments(domain.DriveAttachment{VMID: "vm-1", ReadOnly: true})
		byVM, err := s.GetDrivesByVM(ctx, "vm-1")
		must(t, err)
		if len(byVM) != 1 || !byVM[0].ReadOnlyFor("vm-1") {
			t.Fatalf("GetDrivesByVM = %+v", byVM)
		}
		must(t, detach())
		assertAttachments()
	}

	// Many read-only attachments plus one writer.
	must(t, s.Create(ctx, testVM("vm-2", "two")))
	must(t, s.Create(ctx, testVM("vm-3", "three")))
	must(t, s.AttachDrive(ctx, "drv-1", "vm-1", false))
	must(t, s.AttachDrive(ctx, "drv-1", "vm-2", true))
	must(t, s.AttachDrive(ctx, "drv-1", "vm-3", true))
	assertAttachments(
		domain.DriveAttachment{VMID: "vm-1"},
		domain.DriveAttachment{VMID: "vm-2", ReadOnly: true},
		domain.DriveAttachment{VMID: "vm-3", ReadOnly: true},
	)
	if err := s.AttachDrive(ctx, "drv-1", "vm-2", false); err == nil {
		t.Fatal("second attachment to the same VM succeeded")
	}
	must(t, s.DetachDrive(ctx, "drv-1", "vm-2"))
	if err := s.AttachDrive(ctx, "drv-1", "vm-2", false); err == nil {
		t.Fatal("second writable attachment succeeded")
	}
	byVM, err := s.GetDrivesByVM(ctx, "vm-3")
	must(t, err)
	if len(byVM) != 1 || len(byVM[0].Attachments) != 2 || !byVM[0].ReadOnlyFor("vm-3") || byVM[0].ReadOnlyFor("vm-1") {
		t.Fatalf("GetDrivesByVM(vm-3) = %+v", byVM)
	}
	// Deleting a VM drops only its attachment.
	must(t, s.Delete(ctx, "vm-3"))
	assertAttachments(domain.DriveAttachment{VMID: "vm-1"})

	all, err := s.ListDrives(ctx)
	must(t, err)
	if len(all) != 1 {
		t.Fatalf("ListDrives = %+v", all)
	}
	must(t, s.DeleteDrive(ctx, "drv-1"))
	_, err = s.GetDrive(ctx, "drv-1")
	wantNotFound(t, err)
}

func TestDeviceStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must(t, s.Create(ctx, testVM("vm-1", "one")))
	d := &domain.Device{
		ID: "dev-1", Name: "gpu", HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128",
		Permissions: "rw", GID: 44, CreatedAt: now,
	}
	must(t, s.CreateDevice(ctx, d))

	for name, get := range map[string]func() (*domain.Device, error){
		"GetDevice":       func() (*domain.Device, error) { return s.GetDevice(ctx, "dev-1") },
		"GetDeviceByName": func() (*domain.Device, error) { return s.GetDeviceByName(ctx, "gpu") },
		"ResolveDevice":   func() (*domain.Device, error) { return s.ResolveDevice(ctx, "gpu") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt = got.CreatedAt.UTC()
		if !reflect.DeepEqual(got, d) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, d)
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
	must(t, s.DeleteDevice(ctx, "dev-1"))
	_, err = s.GetDevice(ctx, "dev-1")
	wantNotFound(t, err)
}

func TestTemplateStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seeded, err := s.ListTemplates(ctx)
	must(t, err)
	tpl := &domain.Template{ID: "tpl-1", Name: "custom", Distro: "custom-os", Script: "exec init", CreatedAt: now, UpdatedAt: now}
	must(t, s.CreateTemplate(ctx, tpl))

	for name, get := range map[string]func() (*domain.Template, error){
		"GetTemplate":         func() (*domain.Template, error) { return s.GetTemplate(ctx, "tpl-1") },
		"GetTemplateByName":   func() (*domain.Template, error) { return s.GetTemplateByName(ctx, "custom") },
		"GetTemplateByDistro": func() (*domain.Template, error) { return s.GetTemplateByDistro(ctx, "custom-os") },
		"ResolveTemplate":     func() (*domain.Template, error) { return s.ResolveTemplate(ctx, "custom") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt, got.UpdatedAt = got.CreatedAt.UTC(), got.UpdatedAt.UTC()
		if !reflect.DeepEqual(got, tpl) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tpl)
		}
	}

	must(t, s.UpdateTemplate(ctx, "tpl-1", "renamed", "other-os", "true"))
	got, err := s.GetTemplate(ctx, "tpl-1")
	must(t, err)
	if got.Name != "renamed" || got.Distro != "other-os" || got.Script != "true" {
		t.Fatalf("after update: %+v", got)
	}
	all, err := s.ListTemplates(ctx)
	must(t, err)
	if len(all) != len(seeded)+1 {
		t.Fatalf("ListTemplates = %d, want %d", len(all), len(seeded)+1)
	}
	must(t, s.DeleteTemplate(ctx, "tpl-1"))
	_, err = s.GetTemplate(ctx, "tpl-1")
	wantNotFound(t, err)
}

func TestSnapshotStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must(t, s.Create(ctx, testVM("vm-1", "one")))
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
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, snap)
		}
	}
	all, err := s.ListSnapshots(ctx, "vm-1")
	must(t, err)
	if len(all) != 1 {
		t.Fatalf("ListSnapshots = %+v", all)
	}
	must(t, s.DeleteSnapshot(ctx, "snap-1"))
	_, err = s.GetSnapshot(ctx, "snap-1")
	wantNotFound(t, err)
}

func TestVirtualNetworkStore(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	rule := domain.FirewallRule{
		Direction: domain.FirewallDirectionIngress, Action: "allow", Protocol: "tcp", Port: 443,
	}
	n := &domain.VirtualNetwork{
		ID: "net-1", NodeID: "node-a", Name: "lab", CIDR: "10.1.0.0/24", Gateway: "10.1.0.1",
		BridgeName: "nx-lab", Isolation: domain.NetworkIsolationVPC, VPNExpose: true,
		FirewallRules: []domain.FirewallRule{rule}, CreatedAt: now,
	}
	must(t, s.CreateNetwork(ctx, n))
	if err := s.CreateNetwork(ctx, n); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate: err = %v, want ErrAlreadyExists", err)
	}

	for name, get := range map[string]func() (*domain.VirtualNetwork, error){
		"GetNetwork":       func() (*domain.VirtualNetwork, error) { return s.GetNetwork(ctx, "net-1") },
		"GetNetworkByName": func() (*domain.VirtualNetwork, error) { return s.GetNetworkByName(ctx, "lab") },
		"ResolveNetwork":   func() (*domain.VirtualNetwork, error) { return s.ResolveNetwork(ctx, "lab") },
	} {
		got, err := get()
		must(t, err)
		got.CreatedAt = got.CreatedAt.UTC()
		if !reflect.DeepEqual(got, n) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, n)
		}
	}

	must(t, s.UpdateNetworkPolicy(ctx, "net-1", domain.NetworkIsolationStrict, false, nil))
	got, err := s.GetNetwork(ctx, "net-1")
	must(t, err)
	if got.Isolation != domain.NetworkIsolationStrict || got.VPNExpose || len(got.FirewallRules) != 0 {
		t.Fatalf("after update: %+v", got)
	}
	all, err := s.ListNetworks(ctx)
	must(t, err)
	if len(all) != 1 {
		t.Fatalf("ListNetworks = %+v", all)
	}
	must(t, s.DeleteNetwork(ctx, "net-1"))
	_, err = s.GetNetwork(ctx, "net-1")
	wantNotFound(t, err)
	wantNotFound(t, s.DeleteNetwork(ctx, "net-1"))
	wantNotFound(t, s.UpdateNetworkPolicy(ctx, "net-1", domain.NetworkIsolationNone, false, nil))
}

// The settings and what became of them round-trip, and survive an image update.
func TestVMHealthCheck(t *testing.T) {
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

func TestVMNestedContainers(t *testing.T) {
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

func TestVMRunsAs(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	vm := testVM("vm-runs-as", "runs-as", "blue")
	vm.RunsAs = "agent-1"
	must(t, s.Create(ctx, vm))
	check := func(step, want string) {
		t.Helper()
		got, err := s.Get(ctx, vm.ID)
		must(t, err)
		listed, err := s.List(ctx, domain.VMFilter{Tags: []string{"blue"}})
		must(t, err)
		if len(listed) != 1 {
			t.Fatalf("%s: listed %d VMs", step, len(listed))
		}
		if got.RunsAs != want || listed[0].RunsAs != want {
			t.Fatalf("%s: runs_as %q / %q, want %q", step, got.RunsAs, listed[0].RunsAs, want)
		}
	}
	check("created", "agent-1")
	must(t, s.UpdateImage(ctx, vm.ID, "alpine:edge", ""))
	check("image updated", "agent-1")
	must(t, s.UpdateRunsAs(ctx, vm.ID, ""))
	check("cleared", "")
	must(t, s.UpdateRunsAs(ctx, vm.ID, "agent-2"))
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
