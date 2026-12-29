// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

const ownerPolicy = `{
	"nexus": [
		{"principals": ["agent-a"], "capabilities": ["vm:launch", "drive:create"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5, "max_cores": 8}},
		{"principals": ["agent-b"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 1, "max_cores": 2}},
		{"principals": ["agent-r"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5, "max_cores": 8, "allow_root": true}},
		{"principals": ["agent-admin"], "capabilities": ["node:admin"], "limits": {"allow_do_not_reap": true}}
	]
}`

func seedOwnedVM(t *testing.T, e quotaEnv, name, owner string, state domain.VMState, cores int) {
	t.Helper()
	if err := e.store.Create(context.Background(), &domain.VM{
		ID: name, Name: name, Owner: owner, State: state, Image: "img", Cores: cores,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
}

func storedOwner(t *testing.T, e quotaEnv, id string) string {
	t.Helper()
	vm, err := e.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return vm.Owner
}

func TestSetVMOwnerOperatorOnly(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	if _, err := e.svc.SetVMOwner(e.agent, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("owner itself: err = %v, want ErrForbidden", err)
	}
	if got := storedOwner(t, e, "web"); got != "agent-a" {
		t.Fatalf("owner = %q after refusal", got)
	}
	vm, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a")
	if err != nil {
		t.Fatal(err)
	}
	if vm.Owner != "agent-b" || vm.ID != "web" || storedOwner(t, e, "web") != "agent-b" {
		t.Fatalf("returned %+v, stored %q", vm, storedOwner(t, e, "web"))
	}
	// The old owner is fenced at once: it can no longer change the VM.
	if _, err := e.svc.UpdateResources(e.agent, "web", new(1), nil); err == nil {
		t.Fatal("old owner could still change the VM")
	}
}

func TestSetVMOwnerValidatesTarget(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	for _, owner := range []string{"", " ", "*", "group:ops", "agent-*", " agent-b"} {
		if _, err := e.svc.SetVMOwner(e.admin, "web", owner, "agent-a"); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("owner %q: err = %v, want ErrValidation", owner, err)
		}
	}
}

func TestSetVMOwnerExpectedOwner(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	seedOwnedVM(t, e, "orphan", "", domain.VMStateStopped, 1)
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-c"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale expected: err = %v, want ErrConflict", err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("empty expected on owned VM: err = %v, want ErrConflict", err)
	}
	if storedOwner(t, e, "web") != "agent-a" {
		t.Fatal("stale expected_owner changed the VM")
	}
	if _, err := e.svc.SetVMOwner(e.admin, "orphan", "agent-a", ""); err != nil {
		t.Fatalf("unowned VM with expected \"\": %v", err)
	}
	if storedOwner(t, e, "orphan") != "agent-a" {
		t.Fatal("unowned VM not assigned")
	}
}

func TestSetVMOwnerStoppedOnly(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateRunning, 1)
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("running: err = %v, want ErrInvalidState", err)
	}
	// A running VM is refused even when it already has the requested owner.
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-a", "agent-a"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("running no-op: err = %v, want ErrInvalidState", err)
	}
	if storedOwner(t, e, "web") != "agent-a" {
		t.Fatal("running VM changed owner")
	}
	// A paused VM is stored as running with Paused set: refused too.
	if err := e.store.Create(context.Background(), &domain.VM{
		ID: "paused", Name: "paused", Owner: "agent-a", State: domain.VMStateRunning, Paused: true, Image: "img",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "paused", "agent-b", "agent-a"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("paused: err = %v, want ErrInvalidState", err)
	}
}

// A VM that may run as root moves only to an owner whose policy allows root.
func TestSetVMOwnerAllowRoot(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	if err := e.store.Create(context.Background(), &domain.VM{
		ID: "root", Name: "root", Owner: "agent-a", State: domain.VMStateStopped, Image: "img", Cores: 1, AllowRoot: true,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "root", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("target without allow_root: err = %v, want ErrForbidden", err)
	}
	if storedOwner(t, e, "root") != "agent-a" {
		t.Fatal("refused transfer changed the owner")
	}
	if _, err := e.svc.SetVMOwner(e.admin, "root", "agent-r", "agent-a"); err != nil {
		t.Fatalf("target with allow_root: %v", err)
	}
}

func TestSetVMOwnerTargetQuotaAndRetry(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "big", "agent-a", domain.VMStateStopped, 4)
	seedOwnedVM(t, e, "one", "agent-a", domain.VMStateStopped, 1)
	seedOwnedVM(t, e, "two", "agent-a", domain.VMStateStopped, 1)
	// agent-b's limits apply, not the admin's: 4 cores > max_cores 2.
	if _, err := e.svc.SetVMOwner(e.admin, "big", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("over target quota: err = %v, want ErrForbidden", err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "one", "agent-b", "agent-a"); err != nil {
		t.Fatal(err)
	}
	// A retry with the old expected owner is stale: read the VM again.
	if _, err := e.svc.SetVMOwner(e.admin, "one", "agent-b", "agent-a"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale retry: err = %v, want ErrConflict", err)
	}
	// After reading it again (expected == owner) it succeeds without counting
	// the VM twice against agent-b's max_vms 1.
	if _, err := e.svc.SetVMOwner(e.admin, "one", "agent-b", "agent-b"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	// max_vms 1 for agent-b is now used up.
	if _, err := e.svc.SetVMOwner(e.admin, "two", "agent-b", "agent-a"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("second VM: err = %v, want ErrForbidden", err)
	}
}

func TestSetVMOwnerConcurrentTargetQuota(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "one", "agent-a", domain.VMStateStopped, 1)
	seedOwnedVM(t, e, "two", "agent-a", domain.VMStateStopped, 1)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"one", "two"} {
		wg.Go(func() { _, errs[i] = e.svc.SetVMOwner(e.admin, name, "agent-b", "agent-a") })
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("errors = %v, want exactly one refusal", errs)
	}
}

func TestSetVMOwnerConcurrentStart(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	var wg sync.WaitGroup
	var startErr, ownerErr error
	wg.Go(func() { startErr = e.svc.StartVM(e.admin, "web") })
	wg.Go(func() { _, ownerErr = e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a") })
	wg.Wait()
	vm, err := e.store.Get(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	// Either the owner changed while it was stopped, or the start won and the
	// transfer was refused; never a change of owner after it started.
	if ownerErr == nil && vm.Owner != "agent-b" {
		t.Fatalf("transfer reported done but owner = %q", vm.Owner)
	}
	if ownerErr != nil && (vm.Owner != "agent-a" || !errors.Is(ownerErr, domain.ErrInvalidState)) {
		t.Fatalf("refused transfer: err = %v, owner %q", ownerErr, vm.Owner)
	}
	_ = startErr
}

type failingSync struct {
	mu    sync.Mutex
	fail  bool
	calls int
}

func (f *failingSync) SyncVM(context.Context, *domain.VM) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail {
		return errors.New("cluster unreachable")
	}
	return nil
}
func (*failingSync) DeleteVM(context.Context, string) error                    { return nil }
func (*failingSync) SyncDrive(context.Context, *domain.Drive) error            { return nil }
func (*failingSync) DeleteDrive(context.Context, string) error                 { return nil }
func (*failingSync) SyncNetwork(context.Context, *domain.VirtualNetwork) error { return nil }
func (*failingSync) DeleteNetwork(context.Context, string) error               { return nil }

func TestSetVMOwnerClusterSyncFailure(t *testing.T) {
	e := newPolicyEnv(t, ownerPolicy)
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	cs := &failingSync{fail: true}
	e.svc.SetClusterSync(cs, "node-1")
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("failed sync: err = %v, want ErrUnavailable", err)
	}
	// Fenced locally even though the cluster wasn't told.
	if storedOwner(t, e, "web") != "agent-b" {
		t.Fatal("local owner not set")
	}
	if _, err := e.svc.UpdateResources(e.agent, "web", new(1), nil); err == nil {
		t.Fatal("old owner could act after transfer")
	}
	cs.mu.Lock()
	cs.fail = false
	cs.mu.Unlock()
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale retry: err = %v, want ErrConflict", err)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-b"); err != nil {
		t.Fatalf("retry after sync recovers: %v", err)
	}
	if cs.calls != 2 {
		t.Fatalf("sync calls = %d, want 2", cs.calls)
	}
}

// A durable outbox entry is not convergence: the call still fails with
// ErrUnavailable, and the entry is queued for background recovery.
func TestSetVMOwnerClusterSyncFailureWithOutbox(t *testing.T) {
	st := openOwnStore(t)
	e := newPolicyEnv(t, ownerPolicy, app.WithOutboxStore(st))
	e.openGate()
	seedOwnedVM(t, e, "web", "agent-a", domain.VMStateStopped, 1)
	cs := &failingSync{fail: true}
	e.svc.SetClusterSync(cs, "node-1")
	if _, err := e.svc.SetVMOwner(e.admin, "web", "agent-b", "agent-a"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("failed sync with outbox: err = %v, want ErrUnavailable", err)
	}
	if cs.calls != 1 {
		t.Fatalf("sync calls = %d, want 1 (tried synchronously)", cs.calls)
	}
	entries, err := st.ListOutbox(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("outbox = %+v, want the VM queued", entries)
	}
	if _, err := e.svc.UpdateResources(e.agent, "web", new(1), nil); err == nil {
		t.Fatal("old owner could act after transfer")
	}
}
