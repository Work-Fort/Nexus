// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/ownership"
)

// ownStore is the local hold store and outbox, as the daemon wires them.
type ownStore interface {
	domain.OwnershipStore
	domain.OutboxStore
}

func openOwnStore(t *testing.T) ownStore {
	t.Helper()
	st, err := ownership.Open(":memory:")
	if err != nil {
		t.Fatalf("open ownership store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func ownershipOpts(st ownStore) []func(*app.VMService) {
	return []func(*app.VMService){app.WithOwnershipStore(st), app.WithOutboxStore(st)}
}

// fakeOwnCluster is a cluster syncer with the ownership port: an in-memory model of the Raft
// records, with switches to make it unreachable or refuse.
type fakeOwnCluster struct {
	mu          sync.Mutex
	names       map[string]string // name -> vm ID
	recs        map[string]domain.VMOwnership
	moves       []domain.VMMove
	drives      map[string]string // drive ID -> node
	nets        map[string]string // network ID -> node
	down        bool              // proposals fail as unreachable
	refuse      bool              // proposals are refused with not_owner
	downDeletes bool              // only deletes fail as unreachable
	connected   bool
	lostReply   bool             // reservations apply, but the reply is lost
	onReserve   func()           // runs after a reservation is applied
	now         func() time.Time // stamps reservations
	syncs       []string         // "vm:<id>", "delvm:<id>", "drive:<id>", "deldrive:<id>", "net:<id>", "delnet:<id>"
}

func newFakeOwnCluster() *fakeOwnCluster {
	return &fakeOwnCluster{names: map[string]string{}, recs: map[string]domain.VMOwnership{}, drives: map[string]string{}, nets: map[string]string{}, connected: true}
}

func (f *fakeOwnCluster) propose(what string) error {
	f.syncs = append(f.syncs, what)
	if f.down {
		return domain.ErrUnavailable
	}
	if f.refuse {
		return &domain.ConflictError{Check: "not_owner"}
	}
	return nil
}

func (f *fakeOwnCluster) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.syncs)
}

func (f *fakeOwnCluster) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeOwnCluster) SyncVM(_ context.Context, vm *domain.VM) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.propose("vm:" + vm.ID); err != nil {
		return err
	}
	rec, ok := f.recs[vm.ID]
	if !ok {
		rec = domain.VMOwnership{VMID: vm.ID, Name: vm.Name, OwnerNode: vm.NodeID, Epoch: 1}
	}
	rec.State = string(vm.State)
	f.recs[vm.ID] = rec
	return nil
}

func (f *fakeOwnCluster) DeleteVM(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.downDeletes {
		f.syncs = append(f.syncs, "delvm:"+id)
		return domain.ErrUnavailable
	}
	if err := f.propose("delvm:" + id); err != nil {
		return err
	}
	delete(f.recs, id)
	for n, v := range f.names {
		if v == id {
			delete(f.names, n)
		}
	}
	return nil
}

func (f *fakeOwnCluster) SyncDrive(_ context.Context, d *domain.Drive) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.propose("drive:" + d.ID); err != nil {
		return err
	}
	f.drives[d.ID] = d.NodeID
	return nil
}

func (f *fakeOwnCluster) DeleteDrive(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.propose("deldrive:" + id); err != nil {
		return err
	}
	delete(f.drives, id)
	return nil
}

func (f *fakeOwnCluster) SyncNetwork(_ context.Context, n *domain.VirtualNetwork) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.propose("net:" + n.ID); err != nil {
		return err
	}
	f.nets[n.ID] = n.NodeID
	return nil
}

func (f *fakeOwnCluster) DeleteNetwork(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.propose("delnet:" + id); err != nil {
		return err
	}
	delete(f.nets, id)
	return nil
}

func (f *fakeOwnCluster) ReserveVMName(_ context.Context, vmID, name, node string) error {
	err := f.reserve(vmID, name, node)
	if err == nil && f.onReserve != nil {
		f.onReserve()
	}
	return err
}

func (f *fakeOwnCluster) reserve(vmID, name, node string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return domain.ErrUnavailable
	}
	if other, ok := f.names[name]; ok && other != vmID {
		return &domain.ConflictError{Check: domain.CheckNameExists, VMID: other, Detail: "name " + name + " is taken"}
	}
	f.names[name] = vmID
	rec := domain.VMOwnership{VMID: vmID, Name: name, OwnerNode: node, Epoch: 1, State: domain.VMRecordCreating}
	if f.now != nil {
		rec.UpdatedAt = f.now()
	}
	f.recs[vmID] = rec
	if f.lostReply {
		return domain.ErrUnavailable
	}
	return nil
}

func (f *fakeOwnCluster) VMOwnership(vmID string) (domain.VMOwnership, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.recs[vmID]
	return r, ok, nil
}

func (f *fakeOwnCluster) VMMove(moveID string) (domain.VMMove, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.moves {
		if m.ID == moveID {
			return m, true, nil
		}
	}
	return domain.VMMove{}, false, nil
}

func (f *fakeOwnCluster) VMMoves(vmID string) ([]domain.VMMove, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.VMMove
	for _, m := range f.moves {
		if m.VMID == vmID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeOwnCluster) OwnedVMs(node string) ([]domain.VMOwnership, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.VMOwnership
	for _, r := range f.recs {
		if r.OwnerNode == node {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeOwnCluster) DriveIDs(node string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, n := range f.drives {
		if n == node {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f *fakeOwnCluster) NetworkIDs(node string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, n := range f.nets {
		if n == node {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f *fakeOwnCluster) Connected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected
}

var _ app.ClusterOwnership = (*fakeOwnCluster)(nil)

// newOwnEnv is a stop env whose service keeps holds in st.
func newOwnEnv(t *testing.T) (*stopEnv, ownStore) {
	t.Helper()
	e := newStopEnv(t)
	st := openOwnStore(t)
	e.opts = ownershipOpts(st)
	e.boot()
	return e, st
}

func putHold(t *testing.T, st ownStore, id string, state domain.OwnershipState, move string, epoch uint64) {
	t.Helper()
	if err := st.PutHold(context.Background(), domain.OwnershipHold{VMID: id, State: state, MoveID: move, Epoch: epoch}); err != nil {
		t.Fatalf("put hold: %v", err)
	}
}

func getHold(t *testing.T, st ownStore, id string) (domain.OwnershipHold, bool) {
	t.Helper()
	h, ok, err := st.GetHold(context.Background(), id)
	if err != nil {
		t.Fatalf("get hold: %v", err)
	}
	return h, ok
}

func wantFenced(t *testing.T, err error, id string) {
	t.Helper()
	var ce *domain.ConflictError
	if !errors.As(err, &ce) || ce.Check != domain.CheckFenced || ce.VMID != id || !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("err = %v, want a fenced conflict for %s", err, id)
	}
}

// notHeld lists every way a node can lack the hold it needs to start a VM.
var notHeld = []struct {
	name string
	set  func(t *testing.T, st ownStore, id string)
}{
	{"no hold", func(t *testing.T, st ownStore, id string) {
		if err := st.DeleteHold(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}},
	{"releasing", func(t *testing.T, st ownStore, id string) { putHold(t, st, id, domain.OwnershipReleasing, "mv-1", 1) }},
	{"incoming", func(t *testing.T, st ownStore, id string) { putHold(t, st, id, domain.OwnershipIncoming, "mv-1", 1) }},
	{"fenced", func(t *testing.T, st ownStore, id string) { putHold(t, st, id, domain.OwnershipFenced, "", 2) }},
}

func TestOwnership_CreateHoldsTheVM(t *testing.T) {
	e, st := newOwnEnv(t)
	id := e.run(domain.CreateVMParams{Name: "web"})
	h, ok := getHold(t, st, id)
	if !ok || h.State != domain.OwnershipHeld || h.Epoch != 1 {
		t.Fatalf("hold = %+v, %v", h, ok)
	}
	e.stopNow(id)
	if err := e.svc.DeleteVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, ok := getHold(t, st, id); ok {
		t.Fatal("hold kept after delete")
	}
}

func TestOwnership_APIStartNeedsHold(t *testing.T) {
	ctx := context.Background()
	for _, tc := range notHeld {
		t.Run(tc.name, func(t *testing.T) {
			e, st := newOwnEnv(t)
			id := e.run(domain.CreateVMParams{Name: "web"})
			e.stopNow(id)
			tc.set(t, st, id)
			wantFenced(t, e.svc.StartVM(ctx, id), id)
			if vm := e.get(id); vm.State != domain.VMStateStopped {
				t.Fatalf("fenced vm state = %s", vm.State)
			}
			putHold(t, st, id, domain.OwnershipHeld, "", 2)
			if err := e.svc.StartVM(ctx, id); err != nil {
				t.Fatalf("start once held: %v", err)
			}
		})
	}
}

func TestOwnership_WithoutStoreStartsAsBefore(t *testing.T) {
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{Name: "web"})
	if e.get(id).State != domain.VMStateRunning {
		t.Fatal("vm not running")
	}
}

func TestOwnership_CrashRestartNeedsHold(t *testing.T) {
	for _, tc := range notHeld {
		t.Run(tc.name, func(t *testing.T) {
			st := openOwnStore(t)
			e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, ownershipOpts(st)...)
			id := e.runAlways("vm", domain.RestartStrategyFixed)
			tc.set(t, st, id)
			e.crash(id)
			e.wantNoRestart(id)
			if vm := e.get(id); vm.State != domain.VMStateStopped {
				t.Fatalf("vm = %+v", vm)
			}
		})
	}
	t.Run("held", func(t *testing.T) {
		st := openOwnStore(t)
		e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, ownershipOpts(st)...)
		id := e.runAlways("vm", domain.RestartStrategyFixed)
		e.crash(id)
		e.wantRestartAfter(id, 5*time.Second)
	})
	// The hold is checked when the delayed restart is due, not when the exit is seen.
	t.Run("fenced while waiting", func(t *testing.T) {
		st := openOwnStore(t)
		e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, ownershipOpts(st)...)
		id := e.runAlways("vm", domain.RestartStrategyFixed)
		e.crash(id)
		putHold(t, st, id, domain.OwnershipReleasing, "mv-1", 1)
		e.wantNoRestart(id)
	})
}

func TestOwnership_HealthRestartNeedsHold(t *testing.T) {
	for _, tc := range notHeld {
		t.Run(tc.name, func(t *testing.T) {
			st := openOwnStore(t)
			e := newHealthEnv(t, ownershipOpts(st)...)
			id := e.runChecked(testCheck())
			e.checks(broken, healthy)
			tc.set(t, st, id)
			e.checks(broken, broken, broken)
			e.wantStarts(id, 1)
			e.clock.advance(time.Hour)
			eventually(t, "health monitor idle", e.svc.HealthIdle)
			e.wantStarts(id, 1)
		})
	}
	t.Run("held", func(t *testing.T) {
		st := openOwnStore(t)
		e := newHealthEnv(t, ownershipOpts(st)...)
		id := e.runChecked(testCheck())
		e.checks(broken, healthy)
		e.checks(broken, broken, broken)
		e.wantStarts(id, 2)
	})
}

func TestOwnership_BootStartNeedsHold(t *testing.T) {
	for _, policy := range []domain.RestartPolicy{domain.RestartPolicyOnBoot, domain.RestartPolicyAlways} {
		t.Run(string(policy), func(t *testing.T) {
			for _, tc := range notHeld {
				t.Run(tc.name, func(t *testing.T) {
					e, st := newOwnEnv(t)
					id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: policy})
					e.rt.setRunning(id, false) // the host rebooted
					tc.set(t, st, id)
					// A missing hold is claimed at boot (VMs from before ownership), so take
					// it away again only for the releasing and incoming cases.
					e.restart()
					running, _ := e.rt.TaskRunning(context.Background(), id)
					if tc.name == "no hold" {
						if !running {
							t.Fatal("an unclaimed vm from before ownership was not started at boot")
						}
						return
					}
					if running || e.get(id).State == domain.VMStateRunning {
						t.Fatalf("vm not held was started at boot: %+v", e.get(id))
					}
				})
			}
			t.Run("held", func(t *testing.T) {
				e, _ := newOwnEnv(t)
				id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: policy})
				e.rt.setRunning(id, false)
				e.restart()
				if running, _ := e.rt.TaskRunning(context.Background(), id); !running || e.get(id).State != domain.VMStateRunning {
					t.Fatalf("held vm not started at boot: %+v", e.get(id))
				}
			})
		})
	}
}

// A task that kept running while the daemon was down is stopped when the node no longer holds
// the VM (it was fenced for a move when the daemon died).
func TestOwnership_BootStopsLiveTaskNotHeld(t *testing.T) {
	for _, state := range []domain.OwnershipState{domain.OwnershipReleasing, domain.OwnershipIncoming, domain.OwnershipFenced} {
		t.Run(string(state), func(t *testing.T) {
			e, st := newOwnEnv(t)
			id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: domain.RestartPolicyAlways})
			putHold(t, st, id, state, "mv-1", 1)
			e.restart()
			if running, _ := e.rt.TaskRunning(context.Background(), id); running {
				t.Fatal("live task of a vm not held kept running")
			}
			if vm := e.get(id); vm.State != domain.VMStateStopped {
				t.Fatalf("state = %s", vm.State)
			}
		})
	}
	t.Run("held", func(t *testing.T) {
		e, _ := newOwnEnv(t)
		id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: domain.RestartPolicyAlways})
		e.restart()
		if running, _ := e.rt.TaskRunning(context.Background(), id); !running {
			t.Fatal("held vm's live task was stopped")
		}
	})
}

// VMs from before ownership (no holds at all) are claimed as held at epoch 1 on upgrade.
func TestOwnership_UpgradeClaimsLocalVMs(t *testing.T) {
	e := newStopEnv(t)
	a := e.run(domain.CreateVMParams{Name: "a", RestartPolicy: domain.RestartPolicyAlways})
	b, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	st := openOwnStore(t)
	e.opts = ownershipOpts(st)
	e.restart()
	for _, id := range []string{a, b.ID} {
		if h, ok := getHold(t, st, id); !ok || h.State != domain.OwnershipHeld || h.Epoch != 1 {
			t.Fatalf("hold of %s = %+v, %v", id, h, ok)
		}
	}
	if running, _ := e.rt.TaskRunning(context.Background(), a); !running {
		t.Fatal("claimed vm stopped")
	}
	if err := e.svc.StartVM(context.Background(), b.ID); err != nil {
		t.Fatalf("start claimed vm: %v", err)
	}
	// Claiming leaves holds that exist alone.
	putHold(t, st, b.ID, domain.OwnershipReleasing, "mv-1", 3)
	if n, err := e.svc.ClaimLocalVMs(context.Background()); err != nil || n != 0 {
		t.Fatalf("claim = %d, %v", n, err)
	}
	if h, _ := getHold(t, st, b.ID); h.State != domain.OwnershipReleasing {
		t.Fatalf("claim replaced a hold: %+v", h)
	}
}

func newClusterOwnEnv(t *testing.T) (*stopEnv, ownStore, *fakeOwnCluster) {
	t.Helper()
	e, st := newOwnEnv(t)
	fc := newFakeOwnCluster()
	fc.now = e.clock.now
	e.svc.SetClusterSync(fc, "node-a")
	return e, st, fc
}

func TestOwnership_CreateReservesName(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if got := fc.names["web"]; got != vm.ID {
		t.Fatalf("name reserved for %q, want %q", got, vm.ID)
	}

	// Another node's VM has the name.
	fc.set(func() { fc.names["db"] = "vm-elsewhere" })
	_, err = e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "db"})
	var ce *domain.ConflictError
	if !errors.As(err, &ce) || ce.Check != domain.CheckNameExists || ce.VMID != "vm-elsewhere" {
		t.Fatalf("err = %v, want name_exists with the existing vm", err)
	}
	if vms, _ := e.svc.ListVMs(ctx, domain.VMFilter{}); len(vms) != 1 {
		t.Fatalf("a refused create left vms: %d", len(vms))
	}

	// No leader: the create fails rather than risking a duplicate name.
	fc.set(func() { fc.down = true })
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "cache"}); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("err = %v, want unavailable", err)
	}
}

func TestOwnership_FailedCreateReleasesName(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	e.rt.createErr = errors.New("boom")
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); err == nil {
		t.Fatal("create succeeded")
	}
	if _, ok := fc.names["web"]; ok {
		t.Fatal("name kept by a failed create")
	}
	e.rt.createErr = nil
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); err != nil {
		t.Fatalf("create after the failed one: %v", err)
	}
}

// A release that can't reach the cluster goes through the outbox.
func TestOwnership_FailedCreateReleaseRetried(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	e.rt.createErr = errors.New("boom")
	// Reservation works, but the release after the failure does not.
	fc.set(func() { fc.downDeletes = true })
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); err == nil {
		t.Fatal("create succeeded")
	}
	entries, _ := st.ListOutbox(ctx)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Key, "vm:") {
		t.Fatalf("outbox = %+v", entries)
	}
	fc.set(func() { fc.downDeletes = false })
	if sent, failed := e.svc.FlushClusterOutbox(ctx, e.clock.now()); sent != 1 || failed != 0 {
		t.Fatalf("flush = %d sent, %d failed", sent, failed)
	}
	if _, ok := fc.names["web"]; ok {
		t.Fatal("name not released by the outbox")
	}
}

func TestOwnership_OutboxRetriesWithBackoff(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if got := fc.calls(); len(got) != 0 {
		t.Fatalf("reported before a flush: %v", got)
	}
	fc.set(func() { fc.down = true })
	start := e.clock.now()
	attempts := 0
	at := start
	for _, wait := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		if sent, failed := e.svc.FlushClusterOutbox(ctx, at); sent != 0 || failed != 1 {
			t.Fatalf("flush at %v = %d sent, %d failed", at.Sub(start), sent, failed)
		}
		attempts++
		next := at.Add(wait * time.Second)
		if _, failed := e.svc.FlushClusterOutbox(ctx, next.Add(-time.Millisecond)); failed != 0 {
			t.Fatalf("retried before the %ds backoff", wait)
		}
		at = next
	}
	if n := len(fc.calls()); n != attempts {
		t.Fatalf("attempts = %d, want %d", n, attempts)
	}
	fc.set(func() { fc.down = false })
	if sent, failed := e.svc.FlushClusterOutbox(ctx, at); sent != 1 || failed != 0 {
		t.Fatalf("flush once up = %d sent, %d failed", sent, failed)
	}
	if entries, _ := st.ListOutbox(ctx); len(entries) != 0 {
		t.Fatalf("outbox left %+v", entries)
	}
	if _, ok := fc.recs[vm.ID]; !ok {
		t.Fatal("vm not reported")
	}
}

// A change while an entry backs off reports at once, with fresh attempts.
func TestOwnership_OutboxNewChangeResetsBackoff(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	fc.set(func() { fc.down = true })
	now := e.clock.now()
	for range 4 {
		e.svc.FlushClusterOutbox(ctx, now)
		now = now.Add(time.Minute)
	}
	e.clock.advance(4 * time.Minute)
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	entries, _ := st.ListOutbox(ctx)
	if len(entries) != 1 || entries[0].Attempts != 0 || entries[0].NextAt.After(e.clock.now()) {
		t.Fatalf("outbox = %+v", entries)
	}
}

func TestOwnership_OutboxDropsRefusedAndReportsDeletes(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	fc.set(func() { fc.refuse = true })
	if sent, failed := e.svc.FlushClusterOutbox(ctx, e.clock.now()); sent != 1 || failed != 0 {
		t.Fatalf("refused entry: %d sent, %d failed", sent, failed)
	}
	if entries, _ := st.ListOutbox(ctx); len(entries) != 0 {
		t.Fatalf("refused entry kept: %+v", entries)
	}
	fc.set(func() { fc.refuse = false })
	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.FlushClusterOutbox(ctx, e.clock.now())
	if got := fc.calls(); got[len(got)-1] != "delvm:"+vm.ID {
		t.Fatalf("calls = %v, want the delete last", got)
	}
	if _, ok := fc.names["web"]; ok {
		t.Fatal("name kept after delete")
	}
}

func TestOwnership_ResyncOnConnectAndEveryTenMinutes(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	fc.set(func() {
		fc.connected = false
		fc.drives["drv-stale"] = "node-a" // a record this node no longer has
	})
	connected, next := false, time.Time{}
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	if got := fc.calls(); len(got) != 0 || connected {
		t.Fatalf("reported while disconnected: %v", got)
	}

	fc.set(func() { fc.connected = true; fc.syncs = nil })
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	got := fc.calls()
	if !slices.Contains(got, "vm:"+vm.ID) || !slices.Contains(got, "deldrive:drv-stale") || !connected {
		t.Fatalf("resync on connect = %v", got)
	}
	if want := e.clock.now().Add(10 * time.Minute); !next.Equal(want) {
		t.Fatalf("next resync = %v, want %v", next, want)
	}

	fc.set(func() { fc.syncs = nil })
	e.clock.advance(10*time.Minute - time.Second)
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	if got := fc.calls(); len(got) != 0 {
		t.Fatalf("resynced early: %v", got)
	}
	e.clock.advance(time.Second)
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	if got := fc.calls(); !slices.Contains(got, "vm:"+vm.ID) {
		t.Fatalf("no resync after 10 minutes: %v", got)
	}

	// A lost leader and its return resync again, whenever it is.
	fc.set(func() { fc.connected = false; fc.syncs = nil })
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	fc.set(func() { fc.connected = true })
	e.svc.ClusterOutboxStep(ctx, &connected, &next)
	if got := fc.calls(); !slices.Contains(got, "vm:"+vm.ID) {
		t.Fatalf("no resync on reconnect: %v", got)
	}
}

func TestOwnership_ReconcileNeedsCluster(t *testing.T) {
	e, _ := newOwnEnv(t)
	if _, err := e.svc.ReconcileOwnership(context.Background(), true); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

type reconcileCase struct {
	name string
	// setup returns the VM's ID after arranging the cluster and local state.
	setup func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string
	// want: the reported action ("" = not reported), whether it is unexplained, and the
	// state afterwards.
	action      string
	unexplained bool
	exists      bool
	running     bool
	hold        domain.OwnershipState // "" = no hold
	epoch       uint64
}

func createStopped(t *testing.T, e *stopEnv, name string) string {
	t.Helper()
	vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return vm.ID
}

var reconcileCases = []reconcileCase{
	{
		name: "committed move away deletes the local copy",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipReleasing, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-a", To: "node-b", Epoch: 1, Decided: domain.MoveCommitted})
				fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 2}
			})
			return id
		},
		action: "deleted",
	},
	{
		name: "committed move away without a hold deletes too",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			_ = st.DeleteHold(context.Background(), id)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-a", To: "node-b", Epoch: 1, Decided: domain.MoveCommitted})
				fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 2}
			})
			return id
		},
		action: "deleted",
	},
	{
		name: "aborted move holds again",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipReleasing, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-a", To: "node-b", Epoch: 1, Decided: domain.MoveAborted})
			})
			return id
		},
		action: "held again", exists: true, hold: domain.OwnershipHeld, epoch: 1,
	},
	{
		name: "undecided move stays releasing",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipReleasing, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-a", To: "node-b", Epoch: 1, Decided: domain.MoveUndecided})
				r := fc.recs[id]
				r.MoveID = "mv-1"
				fc.recs[id] = r
			})
			return id
		},
		exists: true, hold: domain.OwnershipReleasing, epoch: 1,
	},
	{
		name: "incoming copy of a committed move becomes held",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipIncoming, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-b", To: "node-a", Epoch: 1, Decided: domain.MoveCommitted})
				fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-a", Epoch: 2}
			})
			return id
		},
		action: "held", exists: true, hold: domain.OwnershipHeld, epoch: 2,
	},
	{
		name: "incoming copy of an aborted move is deleted",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipIncoming, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-b", To: "node-a", Epoch: 1, Decided: domain.MoveAborted})
				fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 1}
			})
			return id
		},
		action: "deleted",
	},
	{
		name: "incoming copy of an unknown move is deleted",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipIncoming, "mv-gone", 1)
			fc.set(func() { fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 1} })
			return id
		},
		action: "deleted",
	},
	{
		name: "incoming copy still arriving is left alone",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			putHold(t, st, id, domain.OwnershipIncoming, "mv-1", 1)
			fc.set(func() {
				fc.moves = append(fc.moves, domain.VMMove{ID: "mv-1", VMID: id, From: "node-b", To: "node-a", Epoch: 1, Decided: domain.MoveUndecided})
				fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 1, MoveID: "mv-1"}
			})
			return id
		},
		exists: true, hold: domain.OwnershipIncoming, epoch: 1,
	},
	{
		name: "forced away while running is stopped and fenced, not deleted",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := e.run(domain.CreateVMParams{Name: "web"})
			fc.set(func() { fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 2} })
			return id
		},
		action: "stopped and fenced", unexplained: true, exists: true, hold: domain.OwnershipFenced, epoch: 2,
	},
	{
		name: "owned here with an older hold epoch updates it",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := e.run(domain.CreateVMParams{Name: "web"})
			fc.set(func() { r := fc.recs[id]; r.Epoch = 4; fc.recs[id] = r })
			return id
		},
		action: "epoch updated", exists: true, running: true, hold: domain.OwnershipHeld, epoch: 4,
	},
	{
		name: "owned here without a hold is held",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			_ = st.DeleteHold(context.Background(), id)
			fc.set(func() { r := fc.recs[id]; r.Epoch = 3; fc.recs[id] = r })
			return id
		},
		action: "held", exists: true, hold: domain.OwnershipHeld, epoch: 3,
	},
	{
		name: "held with no cluster record is reported and kept",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := e.run(domain.CreateVMParams{Name: "web"})
			fc.set(func() { delete(fc.recs, id) })
			return id
		},
		action: "reported to the cluster", unexplained: true, exists: true, running: true, hold: domain.OwnershipHeld, epoch: 1,
	},
	{
		name: "stopped, not held and owned elsewhere is reported and kept",
		setup: func(t *testing.T, e *stopEnv, st ownStore, fc *fakeOwnCluster) string {
			id := createStopped(t, e, "web")
			_ = st.DeleteHold(context.Background(), id)
			fc.set(func() { fc.recs[id] = domain.VMOwnership{VMID: id, Name: "web", OwnerNode: "node-b", Epoch: 1} })
			return id
		},
		action: "none", unexplained: true, exists: true,
	},
}

func findItem(items []domain.ReconcileItem, id string) (domain.ReconcileItem, bool) {
	for _, it := range items {
		if it.VMID == id {
			return it, true
		}
	}
	return domain.ReconcileItem{}, false
}

func TestOwnership_Reconcile(t *testing.T) {
	ctx := context.Background()
	for _, tc := range reconcileCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, dry := range []bool{true, false} {
				e, st, fc := newClusterOwnEnv(t)
				id := tc.setup(t, e, st, fc)
				beforeHold, beforeHas := getHold(t, st, id)
				beforeRunning, _ := e.rt.TaskRunning(ctx, id)

				rep, err := e.svc.ReconcileOwnership(ctx, dry)
				if err != nil {
					t.Fatalf("dry=%v: %v", dry, err)
				}
				if rep.DryRun != dry {
					t.Fatalf("report dry run = %v", rep.DryRun)
				}
				list := rep.Done
				if tc.unexplained {
					list = rep.Unexplained
				}
				it, found := findItem(list, id)
				if tc.action == "" {
					if _, d := findItem(rep.Done, id); d {
						t.Fatalf("dry=%v: unexpected action: %+v", dry, rep)
					}
					if _, u := findItem(rep.Unexplained, id); u {
						t.Fatalf("dry=%v: unexpected finding: %+v", dry, rep)
					}
				} else if !found || it.Action != tc.action {
					t.Fatalf("dry=%v: report = %+v, want %q for %s", dry, rep, tc.action, id)
				}

				_, getErr := e.svc.GetVM(ctx, id)
				exists := getErr == nil
				running, _ := e.rt.TaskRunning(ctx, id)
				h, has := getHold(t, st, id)
				if dry {
					if !exists || running != beforeRunning || has != beforeHas || h.State != beforeHold.State || h.Epoch != beforeHold.Epoch {
						t.Fatalf("dry run changed something: exists=%v running=%v hold=%+v,%v", exists, running, h, has)
					}
					continue
				}
				if exists != tc.exists || running != tc.running {
					t.Fatalf("after: exists=%v running=%v, want %v %v", exists, running, tc.exists, tc.running)
				}
				if tc.hold == "" {
					if has {
						t.Fatalf("hold kept: %+v", h)
					}
				} else if !has || h.State != tc.hold || h.Epoch != tc.epoch {
					t.Fatalf("hold = %+v,%v; want %s epoch %d", h, has, tc.hold, tc.epoch)
				}
				// Whatever reconcile left not held can't start.
				if exists && (!has || h.State != domain.OwnershipHeld) && !running {
					wantFenced(t, e.svc.StartVM(ctx, id), id)
				}
				// A second run has nothing more to do.
				again, err := e.svc.ReconcileOwnership(ctx, false)
				if err != nil {
					t.Fatal(err)
				}
				if it, ok := findItem(again.Done, id); ok {
					t.Fatalf("second run acted again: %+v", it)
				}
			}
		})
	}
}

func TestOwnership_ReconcileReportsOrphans(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	fc.set(func() {
		fc.recs["vm-lost"] = domain.VMOwnership{VMID: "vm-lost", Name: "lost", OwnerNode: "node-a", Epoch: 1}
		fc.moves = append(fc.moves, domain.VMMove{ID: "mv-2", VMID: "vm-arriving", From: "node-b", To: "node-a", Epoch: 1, Decided: domain.MoveUndecided})
	})
	putHold(t, st, "vm-ghost", domain.OwnershipIncoming, "mv-unknown", 1)
	putHold(t, st, "vm-arriving", domain.OwnershipIncoming, "mv-2", 1)
	putHold(t, st, "vm-held", domain.OwnershipHeld, "", 1)

	rep, err := e.svc.ReconcileOwnership(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findItem(rep.Done, "vm-ghost"); !ok || it.Action != "discarded" {
		t.Fatalf("incoming hold of an unknown move: %+v", rep)
	}
	if _, ok := getHold(t, st, "vm-ghost"); ok {
		t.Fatal("ghost hold kept")
	}
	for _, id := range []string{"vm-lost", "vm-arriving", "vm-held"} {
		if _, ok := findItem(rep.Unexplained, id); !ok {
			t.Fatalf("%s not reported: %+v", id, rep)
		}
	}
	if _, ok := getHold(t, st, "vm-held"); !ok {
		t.Fatal("unexplained hold removed")
	}
}

func TestOwnership_UnknownReserveOutcomeReleases(t *testing.T) {
	ctx := context.Background()
	for _, releaseDown := range []bool{false, true} {
		e, st, fc := newClusterOwnEnv(t)
		fc.set(func() { fc.lostReply, fc.downDeletes = true, releaseDown })
		if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); !errors.Is(err, domain.ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
		if releaseDown {
			if entries, _ := st.ListOutbox(ctx); len(entries) != 1 {
				t.Fatalf("outbox = %+v", entries)
			}
			fc.set(func() { fc.downDeletes = false })
			e.svc.FlushClusterOutbox(ctx, e.clock.now())
		}
		if len(fc.names) != 0 || len(fc.recs) != 0 {
			t.Fatalf("releaseDown=%v: kept %v %v", releaseDown, fc.names, fc.recs)
		}
	}
}

func TestOwnership_RefusedReserveDoesNotRelease(t *testing.T) {
	e, _, fc := newClusterOwnEnv(t)
	fc.set(func() { fc.names["db"] = "vm-elsewhere" })
	if _, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "db"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	if got := fc.calls(); len(got) != 0 || fc.names["db"] != "vm-elsewhere" {
		t.Fatalf("calls = %v, names = %v", got, fc.names)
	}
}

func TestOwnership_ReconcileReleasesStaleReservations(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		age      time.Duration
		state    string
		owner    string
		move     string
		released bool
	}{
		{"stale", 10*time.Minute + time.Millisecond, domain.VMRecordCreating, "node-a", "", true},
		{"at the grace period", 10 * time.Minute, domain.VMRecordCreating, "node-a", "", false},
		{"reported vm", time.Hour, "stopped", "node-a", "", false},
		{"another node's", time.Hour, domain.VMRecordCreating, "node-b", "", false},
		{"open move", time.Hour, domain.VMRecordCreating, "node-a", "mv-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, fc := newClusterOwnEnv(t)
			fc.set(func() {
				fc.names["web"] = "vm-lost"
				fc.recs["vm-lost"] = domain.VMOwnership{VMID: "vm-lost", Name: "web", OwnerNode: tc.owner, Epoch: 1,
					State: tc.state, MoveID: tc.move, UpdatedAt: e.clock.now()}
			})
			e.clock.advance(tc.age)
			for _, dry := range []bool{true, false} {
				rep, err := e.svc.ReconcileOwnership(ctx, dry)
				if err != nil {
					t.Fatal(err)
				}
				it, ok := findItem(rep.Done, "vm-lost")
				if ok != tc.released || (ok && it.Action != "released") {
					t.Fatalf("dry=%v: report = %+v", dry, rep)
				}
				_, kept := fc.names["web"]
				if want := dry || !tc.released; kept != want {
					t.Fatalf("dry=%v: name kept = %v, want %v", dry, kept, want)
				}
			}
		})
	}
}

func TestOwnership_ReconcileKeepsReservationOfRunningCreate(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	ran := false
	fc.onReserve = func() {
		e.clock.advance(time.Hour)
		rep, err := e.svc.ReconcileOwnership(ctx, false)
		if err != nil || len(rep.Done) != 0 || len(rep.Unexplained) != 0 {
			t.Errorf("report during create = %+v, %v", rep, err)
		}
		ran = true
	}
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil || !ran || fc.names["web"] != vm.ID {
		t.Fatalf("create = %v, ran %v, names %v", err, ran, fc.names)
	}
}

func TestOwnership_FencedSurvivesRestartUntilGivenBack(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: domain.RestartPolicyAlways})
	fc.set(func() { r := fc.recs[id]; r.OwnerNode, r.Epoch = "node-b", 2; fc.recs[id] = r })
	if _, err := e.svc.ReconcileOwnership(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.svc.SetClusterSync(fc, "node-a")
	if h, _ := getHold(t, st, id); h.State != domain.OwnershipFenced || h.Epoch != 2 {
		t.Fatalf("hold after restart = %+v", h)
	}
	wantFenced(t, e.svc.StartVM(ctx, id), id)

	// A replica that is behind, showing this node at the fenced epoch, doesn't unfence.
	fc.set(func() { r := fc.recs[id]; r.OwnerNode = "node-a"; fc.recs[id] = r })
	if _, err := e.svc.ReconcileOwnership(ctx, false); err != nil {
		t.Fatal(err)
	}
	wantFenced(t, e.svc.StartVM(ctx, id), id)

	fc.set(func() { r := fc.recs[id]; r.Epoch = 3; fc.recs[id] = r })
	if _, err := e.svc.ReconcileOwnership(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatalf("start once given back: %v", err)
	}
}

func TestOwnership_ResyncKeepsBackoff(t *testing.T) {
	ctx := context.Background()
	e, st, fc := newClusterOwnEnv(t)
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	fc.set(func() { fc.down = true })
	for i := range 4 {
		e.svc.FlushClusterOutbox(ctx, e.clock.now().Add(time.Duration(i)*time.Minute))
	}
	before, _ := st.ListOutbox(ctx)
	if err := e.svc.ResyncCluster(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := st.ListOutbox(ctx)
	if len(before) != 1 || !slices.Equal(before, after) || after[0].Attempts != 4 {
		t.Fatalf("resync changed the backoff: %+v -> %+v", before, after)
	}
}

// failingHolds is a hold store whose writes fail.
type failingHolds struct {
	ownStore
	err error
}

func (f failingHolds) PutHold(context.Context, domain.OwnershipHold) error { return f.err }

func TestOwnership_FailedHoldWriteFailsCreate(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	st := openOwnStore(t)
	boom := errors.New("disk full")
	e.opts = ownershipOpts(failingHolds{ownStore: st, err: boom})
	e.boot()
	fc := newFakeOwnCluster()
	e.svc.SetClusterSync(fc, "node-a")

	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"}); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the hold write error", err)
	}
	if vms, _ := e.svc.ListVMs(ctx, domain.VMFilter{}); len(vms) != 0 {
		t.Fatalf("vm record kept: %+v", vms[0])
	}
	if len(fc.names) != 0 || len(fc.recs) != 0 {
		t.Fatalf("reservation kept: %v %v", fc.names, fc.recs)
	}
}

// A delete reaches the cluster at once, so the name is free for the next create.
func TestOwnership_DeleteThenRecreateSameName(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatalf("recreate without an outbox flush: %v", err)
	}
	if fc.names["web"] != again.ID {
		t.Fatalf("names = %v", fc.names)
	}
}

// A VM in a move here can't be deleted: its cluster record and name would be left behind.
func TestOwnership_DeleteRefusedDuringMove(t *testing.T) {
	ctx := context.Background()
	for _, state := range []domain.OwnershipState{domain.OwnershipReleasing, domain.OwnershipIncoming} {
		t.Run(string(state), func(t *testing.T) {
			e, st := newOwnEnv(t)
			id := createStopped(t, e, "web")
			putHold(t, st, id, state, "mv-1", 1)
			err := e.svc.DeleteVM(ctx, id)
			var ce *domain.ConflictError
			if !errors.As(err, &ce) || ce.Check != domain.CheckMoveOpen || ce.VMID != id {
				t.Fatalf("err = %v, want move_open", err)
			}
			if _, err := e.svc.GetVM(ctx, id); err != nil {
				t.Fatalf("vm gone: %v", err)
			}
		})
	}
}

// Only the holder may migrate a VM away.
func TestOwnership_MigrateNeedsHold(t *testing.T) {
	ctx := context.Background()
	for _, tc := range notHeld {
		t.Run(tc.name, func(t *testing.T) {
			e, st := newOwnEnv(t)
			id := createStopped(t, e, "web")
			tc.set(t, st, id)
			_, err := e.svc.MigrateVM(ctx, id, "", "http://192.0.2.10:8377", false)
			wantFenced(t, err, id)
		})
	}
}

// brokenHolds is a hold store that can't be read or written.
type brokenHolds struct {
	ownStore
	err error
}

func (b brokenHolds) GetHold(context.Context, string) (domain.OwnershipHold, bool, error) {
	return domain.OwnershipHold{}, false, b.err
}
func (b brokenHolds) ListHolds(context.Context) ([]domain.OwnershipHold, error) { return nil, b.err }
func (b brokenHolds) PutHold(context.Context, domain.OwnershipHold) error       { return b.err }

// A hold store failure at boot must not stop healthy running VMs.
func TestOwnership_BootLeavesRunningVMsOnHoldStoreError(t *testing.T) {
	e, st := newOwnEnv(t)
	id := e.run(domain.CreateVMParams{Name: "web", RestartPolicy: domain.RestartPolicyAlways})
	if err := st.DeleteHold(context.Background(), id); err != nil { // needs claiming
		t.Fatal(err)
	}
	e.opts = ownershipOpts(brokenHolds{ownStore: st, err: errors.New("disk full")})
	e.restart()
	if running, _ := e.rt.TaskRunning(context.Background(), id); !running {
		t.Fatal("running vm stopped because the hold store failed")
	}
}

// A fenced copy never speaks for the record: once the owner deletes it, resync and the outbox
// must not re-create it (and so take ownership back).
func TestOwnership_FencedCopyNeverRecreatesRecord(t *testing.T) {
	ctx := context.Background()
	e, _, fc := newClusterOwnEnv(t)
	id := e.run(domain.CreateVMParams{Name: "web"})
	fc.set(func() { r := fc.recs[id]; r.OwnerNode, r.Epoch = "node-b", 2; fc.recs[id] = r })
	if _, err := e.svc.ReconcileOwnership(ctx, false); err != nil {
		t.Fatal(err)
	}
	fc.set(func() { delete(fc.recs, id) })
	if err := e.svc.ResyncCluster(ctx); err != nil {
		t.Fatal(err)
	}
	e.svc.QueueVMReport(ctx, id) // a change queued while it was still held
	for i := range 3 {
		e.svc.FlushClusterOutbox(ctx, e.clock.now().Add(time.Duration(i+1)*time.Hour))
	}
	fc.mu.Lock()
	_, back := fc.recs[id]
	fc.mu.Unlock()
	if back {
		t.Fatal("fenced copy re-created the cluster record")
	}
}
