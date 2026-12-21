// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// hookRuntime runs hooks in front of the mock runtime's Create, Start and Stop.
type hookRuntime struct {
	*mockRuntime
	mu      sync.Mutex
	onCreat func(id string) error
	onStart func(id string) error
	stopErr error
}

func (r *hookRuntime) hooks() (func(string) error, func(string) error, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.onCreat, r.onStart, r.stopErr
}

func (r *hookRuntime) Create(ctx context.Context, id, image, rt string, opts ...domain.CreateOpt) error {
	if c, _, _ := r.hooks(); c != nil {
		if err := c(id); err != nil {
			return err
		}
	}
	return r.mockRuntime.Create(ctx, id, image, rt, opts...)
}

func (r *hookRuntime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	if _, s, _ := r.hooks(); s != nil {
		if err := s(id); err != nil {
			return err
		}
	}
	return r.mockRuntime.Start(ctx, id, opts...)
}

func (r *hookRuntime) Stop(ctx context.Context, id string, opts ...domain.StopOpt) error {
	if _, _, err := r.hooks(); err != nil {
		return err
	}
	return r.mockRuntime.Stop(ctx, id, opts...)
}

// failStateStore fails UpdateState to running while failRunning is set.
type failStateStore struct {
	*mockStore
	mu          sync.Mutex
	failRunning bool
}

func (s *failStateStore) UpdateState(ctx context.Context, id string, st domain.VMState, now time.Time) error {
	s.mu.Lock()
	fail := s.failRunning && st == domain.VMStateRunning
	s.mu.Unlock()
	if fail {
		return errors.New("store down")
	}
	return s.mockStore.UpdateState(ctx, id, st, now)
}

func (s *failStateStore) setFail(v bool) {
	s.mu.Lock()
	s.failRunning = v
	s.mu.Unlock()
}

func newAtomicSvc(t *testing.T) (*app.VMService, *hookRuntime, *failStateStore) {
	t.Helper()
	rt := &hookRuntime{mockRuntime: newMockRuntime()}
	st := &failStateStore{mockStore: newMockStore()}
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1 // cap: 32 GiB
	svc := app.NewVMService(st, rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: runcRT}),
		app.WithHostMemory(roomyProbe(), cfg))
	return svc, rt, st
}

func waitEntered(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// Two starts that each fit but not together: the second is refused while the
// first is inside runtime.Start, and fits again once the first has stopped.
func TestConcurrentKataStartsSpendCapOnce(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := newAtomicSvc(t)
	wantNoErr(t, "create a", createKata(svc, "a", 20))
	wantNoErr(t, "create b", createKata(svc, "b", 20))

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	rt.onStart = func(string) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- svc.StartVM(ctx, "a") }()
	waitEntered(t, entered, "a inside runtime.Start")

	wantNoCapacity(t, "start b beside in-flight a", svc.StartVM(ctx, "b"))
	close(release)
	wantNoErr(t, "start a", <-done)
	// a is recorded now and counted once, by the store.
	wantNoCapacity(t, "start b beside running a", svc.StartVM(ctx, "b"))
	wantNoErr(t, "stop a", svc.StopVM(ctx, "a"))
	wantNoErr(t, "start b", svc.StartVM(ctx, "b"))
}

func TestConcurrentWakeAdmitsOnlyWhatFits(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newAtomicSvc(t)
	const n = 6
	names := make([]string, n)
	for i := range names {
		names[i] = string(rune('a' + i))
		wantNoErr(t, "create", createKata(svc, names[i], 12))
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	gate := make(chan struct{})
	for i := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			errs[i] = svc.StartVM(ctx, names[i])
		}()
	}
	close(gate)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else {
			wantNoCapacity(t, "refused start", err)
		}
	}
	if ok != 2 { // 2 x 12 fits in 32 GiB, 3 x 12 doesn't
		t.Fatalf("%d starts succeeded, want 2", ok)
	}
	if got, err := svc.RunningKataMemory(ctx); err != nil || got != 24*gib {
		t.Fatalf("RunningKataMemory = %d, %v; want 24 GiB", got, err)
	}
}

func TestFailedKataStartReleasesMemory(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := newAtomicSvc(t)
	wantNoErr(t, "create a", createKata(svc, "a", 20))
	wantNoErr(t, "create b", createKata(svc, "b", 20))
	rt.onStart = func(string) error { return errors.New("boom") }
	if err := svc.StartVM(ctx, "a"); err == nil {
		t.Fatal("start a succeeded")
	}
	rt.onStart = nil
	wantNoErr(t, "start b", svc.StartVM(ctx, "b"))
}

func TestStoreFailureAfterKataStart(t *testing.T) {
	ctx := context.Background()
	svc, rt, st := newAtomicSvc(t)
	wantNoErr(t, "create a", createKata(svc, "a", 20))
	wantNoErr(t, "create b", createKata(svc, "b", 20))

	// The task is stopped again: the memory is free.
	st.setFail(true)
	if err := svc.StartVM(ctx, "a"); err == nil {
		t.Fatal("start a succeeded with the store down")
	}
	st.setFail(false)
	wantNoErr(t, "start b after cleanup", svc.StartVM(ctx, "b"))
	wantNoErr(t, "stop b", svc.StopVM(ctx, "b"))

	// The task can't be stopped: it may still use the memory, so it stays held.
	rt.mu.Lock()
	rt.stopErr = errors.New("stuck")
	rt.mu.Unlock()
	st.setFail(true)
	if err := svc.StartVM(ctx, "a"); err == nil {
		t.Fatal("start a succeeded with the store down")
	}
	st.setFail(false)
	wantNoCapacity(t, "start b beside the unrecorded a", svc.StartVM(ctx, "b"))
}

// Two reserve-memory creates that each fit but not together.
func TestConcurrentReserveMemoryCreates(t *testing.T) {
	svc, rt, _ := newAtomicSvc(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	rt.onCreat = func(string) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- createKata(svc, "a", 20, domain.TagReserveMemory) }()
	waitEntered(t, entered, "a inside runtime.Create")

	wantNoCapacity(t, "create b beside in-flight a", createKata(svc, "b", 20, domain.TagReserveMemory))
	close(release)
	wantNoErr(t, "create a", <-done)
	// a is stored and counted once: 20 + 12 fills the cap, 20 + 13 doesn't.
	wantNoCapacity(t, "create c", createKata(svc, "c", 13, domain.TagReserveMemory))
	wantNoErr(t, "create d", createKata(svc, "d", 12, domain.TagReserveMemory))
}

// stuckStop makes the runtime's Stop of every VM fail while set.
type stuckRuntime struct {
	*crashRuntime
	smu   sync.Mutex
	stuck bool
}

func (r *stuckRuntime) Stop(ctx context.Context, id string, opts ...domain.StopOpt) error {
	r.smu.Lock()
	stuck := r.stuck
	r.smu.Unlock()
	if stuck {
		return errors.New("stuck")
	}
	return r.crashRuntime.Stop(ctx, id, opts...)
}

func (r *stuckRuntime) setStuck(v bool) {
	r.smu.Lock()
	r.stuck = v
	r.smu.Unlock()
}

// newKataCrashEnv is a crash env of Kata VMs under a 32 GiB cap, whose store
// can fail to record a start and whose runtime can fail to stop a task.
func newKataCrashEnv(t *testing.T) (*crashEnv, *stuckRuntime, *failStateStore) {
	t.Helper()
	e := newStopEnv(t)
	e.cfg.DefaultRuntime = kataRT
	st := &failStateStore{mockStore: e.store}
	cr := &crashRuntime{
		crashingRuntime: &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{})},
		starts:          map[string]int{},
	}
	rt := &stuckRuntime{crashRuntime: cr}
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1
	e.svc = app.NewVMService(st, rt, &cni.NoopNetwork{},
		app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after),
		app.WithHostMemory(roomyProbe(), cfg))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.svc.StartCrashMonitor(ctx)
	return &crashEnv{stopEnv: e, cr: cr, stopMonitor: cancel}, rt, st
}

// leakHold leaves a hold on VM a: its start isn't recorded and its task can't
// be stopped.
func leakHold(t *testing.T, e *crashEnv, rt *stuckRuntime, st *failStateStore, name string) string {
	t.Helper()
	vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name, Runtime: kataRT, MemoryMiB: 20 << 10})
	wantNoErr(t, "create "+name, err)
	rt.setStuck(true)
	st.setFail(true)
	if err := e.svc.StartVM(context.Background(), vm.ID); err == nil {
		t.Fatal("start succeeded with the store down")
	}
	st.setFail(false)
	rt.setStuck(false)
	return vm.ID
}

func TestHoldKeptAfterFailedStopThenReleased(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"stop", "delete", "exit"} {
		t.Run(how, func(t *testing.T) {
			e, rt, st := newKataCrashEnv(t)
			b, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "b", Runtime: kataRT, MemoryMiB: 20 << 10})
			wantNoErr(t, "create b", err)
			a := leakHold(t, e, rt, st, "a")
			wantNoCapacity(t, "start b beside the held a", e.svc.StartVM(ctx, b.ID))
			switch how {
			case "stop":
				wantNoErr(t, "stop a", e.svc.StopVM(ctx, a))
			case "delete":
				wantNoErr(t, "delete a", e.svc.DeleteVM(ctx, a))
			case "exit":
				e.rt.exit(a)
				e.deliver(a)
				eventually(t, "exit to be handled", e.svc.ExitsHandled)
			}
			wantNoErr(t, "start b", e.svc.StartVM(ctx, b.ID))
			// a doesn't count as running either.
			if how != "delete" {
				if vm := e.get(a); vm.State == domain.VMStateRunning {
					t.Fatalf("a = %s, want not running", vm.State)
				}
			}
		})
	}
}

// A crash-monitor restart holds its memory while it restarts.
func TestCrashRestartHoldsMemory(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newKataCrashEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "a", Runtime: kataRT, MemoryMiB: 20 << 10,
		RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed})
	wantNoErr(t, "create a", err)
	b, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "b", Runtime: kataRT, MemoryMiB: 20 << 10})
	wantNoErr(t, "create b", err)
	wantNoErr(t, "start a", e.svc.StartVM(ctx, vm.ID))
	e.crash(vm.ID)

	inStart, release := make(chan struct{}), make(chan struct{})
	e.cr.onStart(func(context.Context, string) error { close(inStart); <-release; return nil })
	advanced := make(chan struct{})
	go func() { e.clock.advance(5 * time.Second); close(advanced) }()
	waitEntered(t, inStart, "the restart inside runtime.Start")
	e.cr.onStart(nil)
	wantNoCapacity(t, "start b beside the restarting a", e.svc.StartVM(ctx, b.ID))
	close(release)
	<-advanced
}

// VMs and holds of another node don't count against this node's cap.
func TestOtherNodeMemoryDoesNotCount(t *testing.T) {
	ctx := context.Background()
	rt := &hookRuntime{mockRuntime: newMockRuntime()}
	st := newMockStore()
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1
	svc := app.NewVMService(st, rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: runcRT, NodeID: "node-1"}),
		app.WithHostMemory(roomyProbe(), cfg))
	st.vms["other"] = &domain.VM{ID: "other", Name: "other", Runtime: kataRT, MemoryMiB: 30 << 10,
		State: domain.VMStateRunning, NodeID: "node-2", Tags: []string{domain.TagReserveMemory}}
	wantNoErr(t, "create a", createKata(svc, "a", 20))
	wantNoErr(t, "start a", svc.StartVM(ctx, "a"))
	wantNoErr(t, "create b", createKata(svc, "b", 12))
	wantNoErr(t, "start b", svc.StartVM(ctx, "b"))
	wantNoCapacity(t, "create c", createKata(svc, "c", 1, domain.TagReserveMemory))
}

// A task that the store has as stopped but the runtime has running is recorded
// as running at startup, so it counts against the cap.
func TestRestoreRecordsUnrecordedKataTask(t *testing.T) {
	ctx := context.Background()
	e, rt, st := newKataCrashEnv(t)
	b, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "b", Runtime: kataRT, MemoryMiB: 20 << 10})
	wantNoErr(t, "create b", err)
	a := leakHold(t, e, rt, st, "a")
	// The task is alive; the daemon restarts and forgets the hold.
	e.rt.setRunning(a, true)
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1
	svc := app.NewVMService(st, rt, &cni.NoopNetwork{},
		app.WithConfig(e.cfg), app.WithHostMemory(roomyProbe(), cfg))
	svc.RestoreVMs(ctx)
	if vm, err := svc.GetVM(ctx, a); err != nil || vm.State != domain.VMStateRunning {
		t.Fatalf("a = %+v, %v; want running", vm, err)
	}
	wantNoCapacity(t, "start b beside the recovered a", svc.StartVM(ctx, b.ID))
}
