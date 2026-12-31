// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// fakePublisher is a firewall that records the published-port rules.
type fakePublisher struct {
	fakeFirewall
	rules   []domain.PublishRule
	allowed []string
	calls   int
	err     error
}

func (f *fakePublisher) SetPublishedPorts(_ context.Context, rules []domain.PublishRule, allowed []string) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.rules = append([]domain.PublishRule(nil), rules...)
	f.allowed = append([]string(nil), allowed...)
	return nil
}

type publishEnv struct {
	store infra.Store
	fw    *fakePublisher
	svc   *app.VMService
}

const testAdvertised = "192.0.2.10:8377"

func newPublishEnv(t *testing.T) *publishEnv {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e := &publishEnv{store: store, fw: &fakePublisher{}}
	e.svc = e.newService()
	return e
}

// newService is a fresh service on the same store: a daemon restart.
func (e *publishEnv) newService() *app.VMService {
	svc := app.NewVMService(e.store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithFirewall(e.fw), app.WithPublishStore(e.store))
	svc.SetAdvertisedAddress(testAdvertised)
	return svc
}

func (e *publishEnv) addVM(t *testing.T, id, ip string, eps ...domain.VMEndpoint) {
	t.Helper()
	ctx := context.Background()
	if err := e.store.Create(ctx, &domain.VM{
		ID: id, Name: id, Owner: "me", State: domain.VMStateRunning, Image: "alpine:latest",
		Runtime: "io.containerd.runc.v2", CreatedAt: time.Now().UTC(), Endpoints: eps,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpdateNetwork(ctx, id, ip, "", ""); err != nil {
		t.Fatal(err)
	}
}

func (e *publishEnv) settings(t *testing.T, minPort, maxPort int) {
	t.Helper()
	if _, err := e.svc.SetPublishSettings(context.Background(), domain.PublishSettings{
		Addresses: []string{"192.0.2.10", "2001:db8::10"}, PortMin: minPort, PortMax: maxPort,
		AllowedSources: []string{"198.51.100.7", "2001:db8:1::7"},
	}); err != nil {
		t.Fatal(err)
	}
}

var (
	webEP     = domain.VMEndpoint{Name: "web", Port: 8080, Protocol: "http", Roles: []string{"ui"}}
	metricsEP = domain.VMEndpoint{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}}
	previewEP = domain.VMEndpoint{Name: "preview", Port: 5173, Protocol: "http", Roles: []string{"preview"}}
)

func addrOf(t *testing.T, svc *app.VMService, vmID, ep string) string {
	t.Helper()
	vm, err := svc.GetVM(context.Background(), vmID)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := vm.Endpoint(ep)
	return e.Address
}

func TestPublish_AllocatesAndShowsAddress(t *testing.T) {
	e := newPublishEnv(t)
	e.addVM(t, "vm-a", "10.88.0.5", webEP, metricsEP, previewEP)
	e.settings(t, 30000, 30009)

	if got := addrOf(t, e.svc, "vm-a", "web"); got != "192.0.2.10:30000" {
		t.Fatalf("web address = %q, want 192.0.2.10:30000", got)
	}
	if got := addrOf(t, e.svc, "vm-a", "metrics"); got != "" {
		t.Fatalf("metrics-only endpoint published at %q", got)
	}
	if got := addrOf(t, e.svc, "vm-a", "preview"); got != "" {
		t.Fatalf("preview-only endpoint published at %q", got)
	}
	// One rule per publish address, both families, pointing at the VM.
	if len(e.fw.rules) != 2 {
		t.Fatalf("rules = %+v", e.fw.rules)
	}
	binds := map[string]bool{}
	for _, r := range e.fw.rules {
		binds[r.BindAddr] = true
		if r.HostPort != 30000 || r.VMIP != "10.88.0.5" || r.VMPort != 8080 {
			t.Fatalf("rule = %+v", r)
		}
	}
	if !binds["192.0.2.10"] || !binds["2001:db8::10"] {
		t.Fatalf("bind addresses = %v", binds)
	}
	if len(e.fw.allowed) != 2 {
		t.Fatalf("allowed = %v", e.fw.allowed)
	}
}

func TestPublish_StableAcrossRestartAndFreedOnDelete(t *testing.T) {
	ctx := context.Background()
	e := newPublishEnv(t)
	e.addVM(t, "vm-a", "10.88.0.5", webEP)
	e.addVM(t, "vm-b", "10.88.0.6", webEP)
	e.settings(t, 30000, 30009)
	a, b := addrOf(t, e.svc, "vm-a", "web"), addrOf(t, e.svc, "vm-b", "web")
	before := append([]domain.PublishRule(nil), e.fw.rules...)

	// Simulated daemon restart: a new service on the same database.
	e.fw.rules = nil
	svc2 := e.newService()
	if err := svc2.ReconcilePublished(ctx); err != nil {
		t.Fatal(err)
	}
	if addrOf(t, svc2, "vm-a", "web") != a || addrOf(t, svc2, "vm-b", "web") != b {
		t.Fatalf("ports moved across restart")
	}
	if len(e.fw.rules) != len(before) {
		t.Fatalf("rules after restart = %+v, before %+v", e.fw.rules, before)
	}
	for i := range before {
		if e.fw.rules[i] != before[i] {
			t.Fatalf("rule %d changed across restart: %+v -> %+v", i, before[i], e.fw.rules[i])
		}
	}

	// Delete vm-a: its port is freed and its rules go; vm-b keeps its port.
	if err := e.store.Delete(ctx, "vm-a"); err != nil {
		t.Fatal(err)
	}
	if err := svc2.ReconcilePublished(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range e.fw.rules {
		if r.VMID == "vm-a" {
			t.Fatalf("stale rule for deleted VM: %+v", r)
		}
	}
	ports, _ := e.store.ListPublishedPorts(ctx)
	if len(ports) != 1 || ports[0].VMID != "vm-b" {
		t.Fatalf("allocations = %+v", ports)
	}
	// A new VM reuses the freed port.
	e.addVM(t, "vm-c", "10.88.0.7", webEP)
	if err := svc2.ReconcilePublished(ctx); err != nil {
		t.Fatal(err)
	}
	if got := addrOf(t, svc2, "vm-c", "web"); got != a {
		t.Fatalf("vm-c address = %q, want reused %q", got, a)
	}
}

func TestPublish_AddressChangeUpdatesRule(t *testing.T) {
	ctx := context.Background()
	e := newPublishEnv(t)
	e.addVM(t, "vm-a", "10.88.0.5", webEP)
	e.settings(t, 30000, 30009)
	if err := e.store.UpdateNetwork(ctx, "vm-a", "10.88.0.99", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReconcilePublished(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range e.fw.rules {
		if r.VMIP != "10.88.0.99" || r.HostPort != 30000 {
			t.Fatalf("rule points at an old address or moved port: %+v", r)
		}
	}
}

func TestPublish_FullRange(t *testing.T) {
	e := newPublishEnv(t)
	e.addVM(t, "vm-a", "10.88.0.5", webEP)
	e.addVM(t, "vm-b", "10.88.0.6", webEP)
	e.settings(t, 30000, 30000)
	if addrOf(t, e.svc, "vm-a", "web") != "192.0.2.10:30000" {
		t.Fatal("vm-a not published")
	}
	if got := addrOf(t, e.svc, "vm-b", "web"); got != "" {
		t.Fatalf("vm-b published at %q from a full range", got)
	}
	if msg := e.svc.PublishError("vm-b"); !strings.Contains(msg, "full") {
		t.Fatalf("vm-b error = %q", msg)
	}
}

func TestPublish_FailedApplyPublishesNothing(t *testing.T) {
	ctx := context.Background()
	e := newPublishEnv(t)
	e.addVM(t, "vm-a", "10.88.0.5", webEP)
	e.fw.err = errors.New("nexus-nft apply: boom")
	if _, err := e.svc.SetPublishSettings(ctx, domain.PublishSettings{
		Addresses: []string{"192.0.2.10"}, PortMin: 30000, PortMax: 30009, AllowedSources: []string{"198.51.100.7"},
	}); err == nil {
		t.Fatal("want the apply error")
	}
	if got := addrOf(t, e.svc, "vm-a", "web"); got != "" {
		t.Fatalf("address %q shown although the firewall refused", got)
	}
	if !strings.Contains(e.svc.PublishError("vm-a"), "boom") {
		t.Fatalf("error not shown on the VM: %q", e.svc.PublishError("vm-a"))
	}
	if ports, _ := e.store.ListPublishedPorts(ctx); len(ports) != 0 {
		t.Fatalf("allocations stored after a failed apply: %+v", ports)
	}
	st, err := e.svc.PublishStatus(ctx)
	if err != nil || st.Error == "" || len(st.Ports) != 0 {
		t.Fatalf("status = %+v, %v", st, err)
	}
}

func TestPublish_AdvertisedAddressMustBePublishAddress(t *testing.T) {
	e := newPublishEnv(t)
	_, err := e.svc.SetPublishSettings(context.Background(), domain.PublishSettings{
		Addresses: []string{"192.0.2.99"}, PortMin: 30000, PortMax: 30009,
	})
	if !errors.Is(err, domain.ErrValidation) || !strings.Contains(err.Error(), "advertised") {
		t.Fatalf("err = %v", err)
	}
}

func TestPublish_RequestAddressIgnored(t *testing.T) {
	eps := domain.StripEndpointAddresses([]domain.VMEndpoint{{Name: "web", Port: 80, Protocol: "http", Address: "203.0.113.1:1"}})
	if eps[0].Address != "" {
		t.Fatal("request address kept")
	}
}
