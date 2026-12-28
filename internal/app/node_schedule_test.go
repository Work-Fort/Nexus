// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// liveNode is a mutable node schedule view, like the scheduler's
// cordon/taint state.
type liveNode struct {
	mu   sync.Mutex
	peer domain.EvictionPeer
}

func (n *liveNode) get() domain.EvictionPeer {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.peer
}

func (n *liveNode) set(p domain.EvictionPeer) {
	n.mu.Lock()
	n.peer = p
	n.mu.Unlock()
}

func wantUnschedulable(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrNodeUnschedulable) {
		t.Fatalf("%s: want ErrNodeUnschedulable, got %v", what, err)
	}
}

func TestCreateVMObeysNodeSchedule(t *testing.T) {
	e := newQuotaEnv(t, 50)
	e.openGate()
	ctx := e.loopback

	// Standalone (no provider) admits.
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "standalone", Cores: 1}); err != nil {
		t.Fatalf("standalone create: %v", err)
	}

	node := &liveNode{}
	e.svc.SetNodeScheduleProvider(node.get)
	inference := domain.EvictionTaint{Key: "inference", Value: "true", Effect: "NoSchedule"}
	refusals := []struct {
		name string
		peer domain.EvictionPeer
	}{
		{"cordoned", domain.EvictionPeer{Name: "n1", Cordoned: true}},
		{"draining", domain.EvictionPeer{Name: "n1", Draining: true}},
		{"noschedule", domain.EvictionPeer{Name: "n1", Taints: []domain.EvictionTaint{inference}}},
		{"noexecute", domain.EvictionPeer{Name: "n1", Taints: []domain.EvictionTaint{{Key: "maint", Effect: "NoExecute"}}}},
	}
	for _, r := range refusals {
		node.set(r.peer)
		_, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "refused-" + r.name, Cores: 1})
		wantUnschedulable(t, r.name, err)
		if _, err := e.store.GetByName(ctx, "refused-"+r.name); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: refused VM was stored (err %v)", r.name, err)
		}
	}

	// PreferNoSchedule is only a preference.
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{{Key: "soft", Effect: "PreferNoSchedule"}}})
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "prefer", Cores: 1}); err != nil {
		t.Fatalf("PreferNoSchedule create: %v", err)
	}

	// Tolerations admit.
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{inference, {Key: "maint", Effect: "NoExecute"}}})
	for i, tags := range [][]string{{"tolerate-any"}} {
		if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "tol-any", Cores: 1, Tags: tags}); err != nil {
			t.Fatalf("tolerated create %d: %v", i, err)
		}
	}
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{inference}})
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "tol-key", Cores: 1, Tags: []string{"tolerate-inference"}}); err != nil {
		t.Fatalf("tolerate-key create: %v", err)
	}

	// Uncordoning and clearing the taints takes effect at once.
	node.set(domain.EvictionPeer{})
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "after", Cores: 1}); err != nil {
		t.Fatalf("create after clearing: %v", err)
	}
}

func TestStartVMObeysNodeSchedule(t *testing.T) {
	e := newQuotaEnv(t, 50)
	e.openGate()
	ctx := e.loopback
	plain, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "plain", Cores: 1})
	if err != nil {
		t.Fatal(err)
	}
	tol, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "tol", Cores: 1, Tags: []string{"tolerate-inference"}})
	if err != nil {
		t.Fatal(err)
	}

	node := &liveNode{}
	e.svc.SetNodeScheduleProvider(node.get)
	for _, p := range []domain.EvictionPeer{
		{Cordoned: true},
		{Draining: true},
		{Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}},
		{Taints: []domain.EvictionTaint{{Key: "maint", Effect: "NoExecute"}}},
	} {
		node.set(p)
		wantUnschedulable(t, "start", e.svc.StartVM(ctx, plain.ID))
		vm, err := e.store.Get(ctx, plain.ID)
		if err != nil {
			t.Fatal(err)
		}
		if vm.State == domain.VMStateRunning {
			t.Fatalf("refused start left the VM running")
		}
	}

	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}})
	if err := e.svc.StartVM(ctx, tol.ID); err != nil {
		t.Fatalf("tolerated start: %v", err)
	}
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{{Key: "soft", Effect: "PreferNoSchedule"}}})
	if err := e.svc.StartVM(ctx, plain.ID); err != nil {
		t.Fatalf("PreferNoSchedule start: %v", err)
	}
}

func volumeCalls(e quotaEnv) int {
	e.volumes.mu.Lock()
	defer e.volumes.mu.Unlock()
	return len(e.volumes.calls)
}

func TestImportVMObeysNodeSchedule(t *testing.T) {
	e := newQuotaEnv(t, 50)
	e.openGate()
	ctx := e.loopback
	imp := func(name string, tags []string) error {
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: name, Tags: tags}}, 0), false)
		return err
	}

	node := &liveNode{}
	e.svc.SetNodeScheduleProvider(node.get)
	inference := domain.EvictionTaint{Key: "inference", Value: "true", Effect: "NoSchedule"}
	for _, r := range []struct {
		name string
		peer domain.EvictionPeer
	}{
		{"cordoned", domain.EvictionPeer{Cordoned: true}},
		{"tainted", domain.EvictionPeer{Taints: []domain.EvictionTaint{inference}}},
		{"no-local", domain.EvictionPeer{Taints: []domain.EvictionTaint{{Key: domain.NodeTaintNoLocalWorkloads, Value: "true", Effect: "NoSchedule"}}}},
	} {
		node.set(r.peer)
		before := volumeCalls(e)
		wantUnschedulable(t, "import "+r.name, imp("imp-"+r.name, []string{"tolerate-no-local-workloads"}))
		if _, err := e.store.GetByName(ctx, "imp-"+r.name); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: refused import stored a VM (err %v)", r.name, err)
		}
		if after := volumeCalls(e); after != before {
			t.Fatalf("%s: refused import touched storage (%d -> %d calls)", r.name, before, after)
		}
	}

	// The manifest's tags carry the VM's tolerations.
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{inference}})
	if err := imp("imp-tolerated", []string{"tolerate-inference"}); err != nil {
		t.Fatalf("tolerated import: %v", err)
	}
	if err := imp("imp-tol-any", []string{"tolerate:inference=true:NoSchedule"}); err != nil {
		t.Fatalf("tolerate:k=v:Effect import: %v", err)
	}
}

func TestCloneSnapshotObeysNodeSchedule(t *testing.T) {
	e := newQuotaEnv(t, 50)
	e.openGate()
	ctx := e.loopback
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "src", Cores: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateSnapshot(ctx, vm.ID, "s"); err != nil {
		t.Fatal(err)
	}

	node := &liveNode{}
	e.svc.SetNodeScheduleProvider(node.get)
	for i, p := range []domain.EvictionPeer{
		{Cordoned: true},
		{Draining: true},
		{Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}},
	} {
		node.set(p)
		name := fmt.Sprintf("clone-%d", i)
		_, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", name)
		wantUnschedulable(t, "clone", err)
		if _, err := e.store.GetByName(ctx, name); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("refused clone stored a VM (err %v)", err)
		}
	}

	// The cloud-broker system taint never blocks an ordinary VM.
	node.set(domain.EvictionPeer{Taints: []domain.EvictionTaint{{Key: domain.NodeTaintCloudBroker, Value: "true", Effect: "NoSchedule"}}})
	if _, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", "clone-ok"); err != nil {
		t.Fatalf("clone on cloud broker: %v", err)
	}
}
