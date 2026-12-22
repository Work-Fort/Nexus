// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// fakeClock drives stop deadlines by hand.
type fakeClock struct {
	mu     sync.Mutex
	t      time.Time
	nextID int
	timers map[int]fakeTimer
}

type fakeTimer struct {
	at time.Time
	f  func()
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), timers: map[int]fakeTimer{}}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) after(d time.Duration, f func()) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d <= 0 {
		go f()
		return func() {}
	}
	id := c.nextID
	c.nextID++
	c.timers[id] = fakeTimer{at: c.t.Add(d), f: f}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.timers, id)
	}
}

// next is the time until the earliest pending timer.
func (c *fakeClock) next() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := time.Duration(1<<63 - 1)
	for _, tm := range c.timers {
		d = min(d, tm.at.Sub(c.t))
	}
	return d
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	var due []func()
	for id, tm := range c.timers {
		if !tm.at.After(c.t) {
			due = append(due, tm.f)
			delete(c.timers, id)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

// stopRuntime is a runtime whose VMs exit only when told to.
type stopRuntime struct {
	*mockRuntime
	smu      sync.Mutex
	exits    map[string]chan struct{}
	signals  int
	sigkills int
	graces   []time.Duration // Grace of each stop without StopControl
	signalFn func() error
	killErr  error
	onExit   func(id string, code uint32)
	// startedHook runs at the end of each start.
	startedHook func()
}

func newStopRuntime() *stopRuntime {
	return &stopRuntime{mockRuntime: newMockRuntime(), exits: map[string]chan struct{}{}}
}

func (r *stopRuntime) exitCh(id string) chan struct{} {
	r.smu.Lock()
	defer r.smu.Unlock()
	if r.exits[id] == nil {
		r.exits[id] = make(chan struct{})
	}
	return r.exits[id]
}

func (r *stopRuntime) setRunning(id string, running bool) {
	r.mu.Lock()
	r.containers[id] = running
	r.mu.Unlock()
}

// exit makes VM id's main process exit by itself.
func (r *stopRuntime) exit(id string) {
	ch := r.exitCh(id)
	r.setRunning(id, false)
	close(ch)
}

func (r *stopRuntime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	r.smu.Lock()
	r.exits[id] = make(chan struct{})
	hook := r.startedHook
	r.smu.Unlock()
	err := r.mockRuntime.Start(ctx, id, opts...)
	if hook != nil {
		hook()
	}
	return err
}

func (r *stopRuntime) counts() (signals, sigkills int) {
	r.smu.Lock()
	defer r.smu.Unlock()
	return r.signals, r.sigkills
}

func (r *stopRuntime) Stop(ctx context.Context, id string, opts ...domain.StopOpt) error {
	var cfg domain.StopConfig
	for _, o := range opts {
		o(&cfg)
	}
	running, _ := r.TaskRunning(ctx, id)
	if cfg.Control == nil || !running {
		r.smu.Lock()
		if cfg.Control == nil && running {
			r.graces = append(r.graces, cfg.Grace)
		}
		r.smu.Unlock()
		r.setRunning(id, false)
		return nil
	}
	exited := r.exitCh(id)
	if !cfg.Control.SkipSignal {
		if r.signalFn != nil {
			if err := r.signalFn(); err != nil {
				return err
			}
		}
		r.smu.Lock()
		r.signals++
		r.smu.Unlock()
		cfg.Control.Signaled()
	}
	select {
	case <-exited:
	case <-cfg.Control.Kill:
		r.smu.Lock()
		r.sigkills++
		err := r.killErr
		r.smu.Unlock()
		if err != nil {
			return err
		}
		r.setRunning(id, false)
	case <-ctx.Done():
		return ctx.Err()
	}
	if r.onExit != nil {
		r.onExit(id, 143)
	}
	return nil
}

type stopEnv struct {
	t     *testing.T
	store *mockStore
	rt    *stopRuntime
	clock *fakeClock
	svc   *app.VMService
	cfg   app.VMServiceConfig
	opts  []func(*app.VMService) // extra service options for every boot
}

func newStopEnv(t *testing.T) *stopEnv {
	e := &stopEnv{t: t, store: newMockStore(), rt: newStopRuntime(), clock: newFakeClock()}
	e.cfg = app.VMServiceConfig{DefaultImage: "img", DefaultRuntime: "runc", DetachOnShutdown: true}
	e.boot()
	t.Cleanup(func() { e.svc.Shutdown(context.Background()) })
	return e
}

// boot replaces the service, as a new daemon process would.
func (e *stopEnv) boot() {
	opts := append([]func(*app.VMService){app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after)}, e.opts...)
	e.svc = app.NewVMService(e.store, e.rt, &cni.NoopNetwork{}, opts...)
}

func (e *stopEnv) restart() {
	e.svc.Shutdown(context.Background())
	e.boot()
	e.svc.RestoreVMs(context.Background())
}

func (e *stopEnv) run(p domain.CreateVMParams) string {
	e.t.Helper()
	if p.Name == "" {
		p.Name = "web"
	}
	p.Shell = "/bin/sh"
	vm, err := e.svc.CreateVM(context.Background(), p)
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	if err := e.svc.StartVM(context.Background(), vm.ID); err != nil {
		e.t.Fatalf("start: %v", err)
	}
	return vm.ID
}

func (e *stopEnv) get(id string) *domain.VM {
	e.t.Helper()
	vm, err := e.svc.GetVM(context.Background(), id)
	if err != nil {
		e.t.Fatalf("get: %v", err)
	}
	return vm
}

func (e *stopEnv) drain(id string, graceSec int) {
	e.t.Helper()
	if err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{GraceSec: &graceSec, Async: true}); err != nil {
		e.t.Fatalf("async stop: %v", err)
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (e *stopEnv) waitStopped(id string) *domain.VM {
	e.t.Helper()
	eventually(e.t, "vm to stop", func() bool { return e.get(id).State == domain.VMStateStopped })
	return e.get(id)
}

func (e *stopEnv) wantCounts(signals, sigkills int) {
	e.t.Helper()
	if s, k := e.rt.counts(); s != signals || k != sigkills {
		e.t.Fatalf("signals, sigkills = %d, %d; want %d, %d", s, k, signals, sigkills)
	}
}

func TestStop_GracePeriod(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		setting  int
		request  *int
		grace    time.Duration
		overruns bool
	}{
		{"default overrun", 0, nil, 10 * time.Second, true},
		{"vm setting, exits late but in time", 60, nil, time.Minute, false},
		{"vm setting overrun", 60, nil, time.Minute, true},
		{"request overrides vm setting", 60, new(1800), 30 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{StopGraceSec: tc.setting})
			done := make(chan error, 1)
			go func() { done <- e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{GraceSec: tc.request}) }()
			eventually(t, "signal", func() bool { s, _ := e.rt.counts(); return s == 1 })

			e.clock.advance(tc.grace - time.Second)
			e.wantCounts(1, 0)
			select {
			case err := <-done:
				t.Fatalf("stop returned early: %v", err)
			default:
			}
			wantKills := 0
			if tc.overruns {
				e.clock.advance(time.Second)
				wantKills = 1
			} else {
				e.rt.exit(id)
			}
			if err := <-done; err != nil {
				t.Fatalf("stop: %v", err)
			}
			e.wantCounts(1, wantKills)
			vm := e.get(id)
			if vm.State != domain.VMStateStopped || vm.ExitReason != domain.ExitReasonStopped || vm.DrainDeadline != nil || !vm.StopHold {
				t.Fatalf("vm after stop = %+v", vm)
			}
		})
	}
}

func TestStop_ClientDisconnectKeepsGrace(t *testing.T) {
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{StopGraceSec: 60})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.svc.StopVM(ctx, id) }()
	eventually(t, "signal", func() bool { s, _ := e.rt.counts(); return s == 1 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stop = %v, want canceled", err)
	}
	e.clock.advance(59 * time.Second)
	if vm := e.get(id); !vm.Draining() {
		t.Fatalf("vm not left draining: %+v", vm)
	}
	e.wantCounts(1, 0)
	e.rt.exit(id)
	e.waitStopped(id)
	e.wantCounts(1, 0)
}

func TestDrain_LifecycleAndConflicts(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{IdleTimeoutSec: 1, MaxDurationSec: 1})
	e.drain(id, 1800)

	vm := e.get(id)
	if !vm.Draining() || vm.State != domain.VMStateRunning || !vm.DrainDeadline.Equal(e.clock.now().Add(30*time.Minute)) {
		t.Fatalf("draining vm = %+v", vm)
	}
	if _, err := e.svc.ExecVM(ctx, id, []string{"true"}); err != nil {
		t.Fatalf("exec while draining: %v", err)
	}
	if err := e.svc.StartVM(ctx, id); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("start while draining = %v", err)
	}
	if _, err := e.svc.UpdateImage(ctx, id, "new"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("update image while draining = %v", err)
	}
	if _, err := e.svc.MigrateVM(ctx, id, "", "http://peer", true); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("migrate while draining = %v", err)
	}
	if n := e.svc.ReapExpiredVMs(ctx, time.Now().Add(time.Hour)); n != 0 {
		t.Fatalf("reaped %d draining vms", n)
	}

	// Repeats: no second signal, never later, sooner only when asked.
	want := *vm.DrainDeadline
	e.drain(id, 3600)
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: true}); err != nil {
		t.Fatal(err)
	}
	if got := e.get(id).DrainDeadline; !got.Equal(want) {
		t.Fatalf("deadline moved to %v, want %v", got, want)
	}
	e.drain(id, 60)
	if got := e.get(id).DrainDeadline; !got.Equal(e.clock.now().Add(time.Minute)) {
		t.Fatalf("deadline not shortened: %v", got)
	}
	e.wantCounts(1, 0)
	e.clock.advance(time.Minute)
	e.waitStopped(id)
	e.wantCounts(1, 1)
}

// A draining VM still writes to its rootfs and drives, so it can't be
// snapshotted or exported until it has exited.
func TestDrain_RefusesSnapshotAndExport(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e := newStopEnv(t)
	e.svc = app.NewVMService(store, e.rt, &cni.NoopNetwork{}, app.WithConfig(e.cfg),
		app.WithStopClock(e.clock.now, e.clock.after), app.WithSnapshotStore(store))
	id := e.run(domain.CreateVMParams{})
	e.drain(id, 60)
	if vm := e.get(id); !vm.Draining() {
		t.Fatalf("vm not draining: %+v", vm)
	}

	if _, err := e.svc.CreateSnapshot(ctx, id, "s1"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("snapshot while draining = %v, want ErrInvalidState", err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(ctx, id, false, &buf); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("export while draining = %v, want ErrInvalidState", err)
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes for a refused export", buf.Len())
	}
	if calls := e.rt.snapshotCalls; len(calls) != 0 {
		t.Errorf("SnapshotRootfs called on a draining VM: %v", calls)
	}
	if snaps, err := e.svc.ListSnapshots(ctx, id); err != nil || len(snaps) != 0 {
		t.Errorf("snapshots = %v, %v; want none", snaps, err)
	}
	// The refusals leave the drain alone.
	if vm := e.get(id); !vm.Draining() {
		t.Errorf("vm no longer draining: %+v", vm)
	}
	e.wantCounts(1, 0)

	e.rt.exit(id)
	e.waitStopped(id)
	if _, err := e.svc.CreateSnapshot(ctx, id, "s1"); err != nil {
		t.Errorf("snapshot after the drain: %v", err)
	}
	if err := e.svc.ExportVM(ctx, id, false, &buf); err != nil {
		t.Errorf("export after the drain: %v", err)
	}
}

func TestDrain_StaysStoppedUntilStarted(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []domain.RestartPolicy{domain.RestartPolicyAlways, domain.RestartPolicyOnBoot} {
		t.Run(string(policy), func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{RestartPolicy: policy})
			e.drain(id, 60)
			e.rt.exit(id)
			e.waitStopped(id)
			e.restart()
			if _, err := e.svc.UpdateImage(ctx, id, "new"); err != nil {
				t.Fatalf("update image: %v", err)
			}
			e.restart()
			vm := e.get(id)
			if vm.State != domain.VMStateStopped || !vm.StopHold || vm.RestartPolicy != policy {
				t.Fatalf("held vm = %+v", vm)
			}

			if err := e.svc.StartVM(ctx, id); err != nil {
				t.Fatalf("start: %v", err)
			}
			if e.get(id).StopHold {
				t.Fatal("start did not clear the hold")
			}
			// The policy applies again: the VM comes back after a host reboot.
			e.rt.setRunning(id, false)
			e.restart()
			if vm := e.get(id); vm.State != domain.VMStateRunning {
				t.Fatalf("vm not started at boot: %+v", vm)
			}
		})
	}
}

// bootPolicies are the policies that start a VM at boot.
var bootPolicies = []domain.RestartPolicy{domain.RestartPolicyAlways, domain.RestartPolicyOnBoot}

// wantHeldUntilStarted checks that VM id stays stopped across a daemon restart,
// and that its restart policy applies again once it was started.
func (e *stopEnv) wantHeldUntilStarted(id string) {
	e.t.Helper()
	for _, when := range []string{"after the stop", "after a daemon restart"} {
		if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.StopHold {
			e.t.Fatalf("vm %s = %+v, want it held stopped", when, vm)
		}
		e.restart()
	}
	if err := e.svc.StartVM(context.Background(), id); err != nil {
		e.t.Fatalf("start: %v", err)
	}
	if e.get(id).StopHold {
		e.t.Fatal("start did not clear the hold")
	}
	e.rt.setRunning(id, false) // host reboot
	e.restart()
	if vm := e.get(id); vm.State != domain.VMStateRunning {
		e.t.Fatalf("vm not started at boot: %+v", vm)
	}
	if running, _ := e.rt.TaskRunning(context.Background(), id); !running {
		e.t.Fatal("vm has no task after boot")
	}
}

func TestSyncStop_StaysStoppedUntilStarted(t *testing.T) {
	for _, policy := range bootPolicies {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s force=%v", policy, force), func(t *testing.T) {
				e := newStopEnv(t)
				id := e.run(domain.CreateVMParams{RestartPolicy: policy})
				if !force {
					e.rt.exit(id) // exits as soon as it is told to
				}
				if err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{Force: force}); err != nil {
					t.Fatal(err)
				}
				e.wantHeldUntilStarted(id)
			})
		}
	}
}

func TestStop_OfStoppedVMHolds(t *testing.T) {
	ctx := context.Background()
	for _, policy := range bootPolicies {
		for _, async := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s async=%v", policy, async), func(t *testing.T) {
				e := newStopEnv(t)
				id := e.run(domain.CreateVMParams{RestartPolicy: policy})
				e.rt.exit(id)
				if err := e.store.UpdateState(ctx, id, domain.VMStateStopped, time.Now()); err != nil {
					t.Fatal(err)
				}
				if e.get(id).StopHold {
					t.Fatal("vm held before it was stopped")
				}
				for range 2 {
					if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: async}); err != nil {
						t.Fatal(err)
					}
				}
				e.wantCounts(0, 0)
				e.wantHeldUntilStarted(id)
			})
		}
	}
}

// Only an explicit stop holds a VM: one that ran until the daemon shut down or
// the host went away is started again.
func TestRestore_RunningVMsComeBack(t *testing.T) {
	ctx := context.Background()
	for _, policy := range bootPolicies {
		for _, graceful := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s graceful=%v", policy, graceful), func(t *testing.T) {
				e := newStopEnv(t)
				e.cfg.DetachOnShutdown = false
				e.boot()
				id := e.run(domain.CreateVMParams{RestartPolicy: policy})
				want := domain.VMStateRunning
				if graceful {
					e.svc.Shutdown(ctx)
					want = domain.VMStateStopped
				} else {
					e.rt.setRunning(id, false)
				}
				if vm := e.get(id); vm.State != want || vm.StopHold {
					t.Fatalf("vm while the daemon is down = %+v", vm)
				}
				e.boot()
				e.svc.RestoreVMs(ctx)
				if vm := e.get(id); vm.State != domain.VMStateRunning || vm.StopHold {
					t.Fatalf("vm not started at boot: %+v", vm)
				}
				if running, _ := e.rt.TaskRunning(ctx, id); !running {
					t.Fatal("vm has no task after boot")
				}
			})
		}
	}
}

// crashingRuntime delivers exit events to the crash monitor on demand.
type crashingRuntime struct {
	*stopRuntime
	events chan string
	seen   chan struct{}
	// next, if set, describes the next exits instead of a plain exit code 1.
	next func(id string) domain.ExitEvent
}

func (r *crashingRuntime) WatchExits(ctx context.Context, cb func(domain.ExitEvent)) error {
	for {
		select {
		case id := <-r.events:
			ev := domain.ExitEvent{ContainerID: id, ExitCode: 1}
			if r.next != nil {
				ev = r.next(id)
			}
			cb(ev)
			r.seen <- struct{}{}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func TestDrain_CrashMonitorDoesNotRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := newStopEnv(t)
	cr := &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{})}
	e.svc = app.NewVMService(e.store, cr, &cni.NoopNetwork{}, app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after))
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyImmediate})
	e.svc.StartCrashMonitor(ctx)
	fire := func() { cr.events <- id; <-cr.seen; eventually(t, "exit to be handled", e.svc.ExitsHandled) }

	e.drain(id, 60)
	fire() // the exit event overtakes the stop
	if vm := e.get(id); !vm.Draining() {
		t.Fatalf("crash monitor touched a draining vm: %+v", vm)
	}
	e.rt.exit(id)
	e.waitStopped(id)
	eventually(t, "stop to finish", func() bool { return !e.svc.Stopping(id) })
	fire()
	if vm := e.get(id); vm.State != domain.VMStateStopped || vm.ExitReason != domain.ExitReasonStopped {
		t.Fatalf("vm restarted after drain: %+v", vm)
	}

	// A held VM that could not be taken down is recorded, not restarted.
	if err := e.store.UpdateState(ctx, id, domain.VMStateRunning, time.Now()); err != nil {
		t.Fatal(err)
	}
	fire()
	if vm := e.get(id); vm.State != domain.VMStateStopped || vm.ExitReason != domain.ExitReasonCrashed {
		t.Fatalf("held vm after crash: %+v", vm)
	}

	// Without a hold the policy still applies.
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	e.rt.exit(id)
	fire()
	eventually(t, "always vm to restart", func() bool { return e.get(id).State == domain.VMStateRunning })
}

func TestDrain_DaemonRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		// down changes the world while no daemon runs.
		down      func(e *stopEnv, id string)
		after     func(e *stopEnv, id string)
		wantKills int
	}{
		{"alive, finishes in the remaining time", func(e *stopEnv, _ string) { e.clock.advance(30 * time.Second) },
			func(e *stopEnv, id string) {
				e.clock.advance(29 * time.Second)
				e.wantCounts(1, 0)
				if vm := e.get(id); !vm.Draining() {
					e.t.Fatalf("drain not resumed: %+v", vm)
				}
				e.rt.exit(id)
			}, 0},
		{"alive, overruns the remaining time", func(e *stopEnv, _ string) { e.clock.advance(30 * time.Second) },
			func(e *stopEnv, _ string) {
				e.clock.advance(29 * time.Second)
				e.wantCounts(1, 0)
				e.clock.advance(time.Second)
			}, 1},
		{"deadline passed", func(e *stopEnv, _ string) { e.clock.advance(time.Hour) }, func(*stopEnv, string) {}, 1},
		{"task gone", func(e *stopEnv, id string) { e.rt.exit(id) }, func(*stopEnv, string) {}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways})
			e.drain(id, 60)
			e.svc.Shutdown(context.Background())
			if vm := e.get(id); !vm.Draining() || !vm.StopHold {
				t.Fatalf("detaching shutdown changed the drain: %+v", vm)
			}
			e.wantCounts(1, 0)
			tc.down(e, id)
			e.boot()
			e.svc.RestoreVMs(context.Background())
			tc.after(e, id)
			vm := e.waitStopped(id)
			if !vm.StopHold || vm.DrainDeadline != nil || vm.ExitReason != domain.ExitReasonStopped {
				t.Fatalf("vm after resumed drain = %+v", vm)
			}
			e.wantCounts(1, tc.wantKills)
		})
	}
}

func TestShutdown_BoundsDrainsWhenNotDetached(t *testing.T) {
	e := newStopEnv(t)
	e.cfg.DetachOnShutdown = false
	e.boot()
	draining := e.run(domain.CreateVMParams{Name: "draining"})
	plain := e.run(domain.CreateVMParams{Name: "plain", StopGraceSec: 3600})
	e.drain(draining, 1800)

	done := make(chan struct{})
	go func() { e.svc.Shutdown(context.Background()); close(done) }()
	eventually(t, "plain vm to stop", func() bool { return e.get(plain).State == domain.VMStateStopped })
	select {
	case <-done:
		t.Fatal("shutdown did not wait for the draining vm")
	default:
	}
	e.clock.advance(domain.DefaultStopGrace)
	<-done
	if vm := e.get(draining); vm.State != domain.VMStateStopped || !vm.StopHold {
		t.Fatalf("draining vm after shutdown = %+v", vm)
	}
	e.wantCounts(1, 1)
	if len(e.rt.graces) != 1 || e.rt.graces[0] != domain.DefaultStopGrace {
		t.Fatalf("shutdown graces = %v, want the default", e.rt.graces)
	}
	if err := e.svc.StopVM(context.Background(), plain); err != nil {
		t.Fatalf("stop of a stopped vm after shutdown: %v", err)
	}
}

func TestDelete_OverridesDrain(t *testing.T) {
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	e.drain(id, 1800)
	done := make(chan error, 1)
	go func() { done <- e.svc.DeleteVM(context.Background(), id) }()
	eventually(t, "deadline to be cut", func() bool { return e.clock.next() <= domain.DefaultStopGrace })
	e.clock.advance(domain.DefaultStopGrace)
	if err := <-done; err != nil {
		t.Fatalf("delete: %v", err)
	}
	e.wantCounts(1, 1)
	if _, err := e.svc.GetVM(context.Background(), id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("vm still there: %v", err)
	}
}

func TestDrain_Failures(t *testing.T) {
	ctx := context.Background()
	t.Run("signal fails", func(t *testing.T) {
		e := newStopEnv(t)
		id := e.run(domain.CreateVMParams{})
		e.rt.signalFn = func() error { return errors.New("boom") }
		for _, async := range []bool{true, false} {
			if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: async}); err == nil {
				t.Fatalf("async=%v: want error", async)
			}
			if vm := e.get(id); vm.State != domain.VMStateRunning || vm.Draining() || vm.StopHold {
				t.Fatalf("async=%v: vm after failed signal = %+v", async, vm)
			}
		}
		e.rt.signalFn = nil
		e.drain(id, 60)
	})
	t.Run("kill fails", func(t *testing.T) {
		e := newStopEnv(t)
		id := e.run(domain.CreateVMParams{})
		e.rt.killErr = errors.New("stuck")
		e.drain(id, 60)
		e.clock.advance(time.Minute)
		eventually(t, "drain to fail", func() bool { return !e.get(id).Draining() })
		if vm := e.get(id); vm.State != domain.VMStateRunning || !vm.StopHold {
			t.Fatalf("vm after failed kill = %+v", vm)
		}
	})
}

func TestStopGrace_Validation(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	for _, sec := range []int{-1, 3601} {
		if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", StopGraceSec: sec}); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("create with %d = %v", sec, err)
		}
		if _, err := e.svc.UpdateStopGrace(ctx, id, sec); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("update to %d = %v", sec, err)
		}
	}
	for _, sec := range []int{-1, 0, 3601} {
		if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{GraceSec: &sec}); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("stop with %d = %v", sec, err)
		}
	}
	e.wantCounts(0, 0)
	for _, sec := range []int{3600, 0} {
		if vm, err := e.svc.UpdateStopGrace(ctx, id, sec); err != nil || vm.StopGraceSec != sec || e.get(id).StopGraceSec != sec {
			t.Errorf("update to %d = %+v, %v", sec, vm, err)
		}
	}
}

func TestStopGrace_ExportImport(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "src", StopGraceSec: 120})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(ctx, vm.ID, false, &buf); err != nil {
		t.Fatalf("export: %v", err)
	}
	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(ctx, &buf, false)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if res.VM.StopGraceSec != 120 {
		t.Fatalf("imported stop grace = %d", res.VM.StopGraceSec)
	}
	m := app.ExportManifest{Version: 1, VM: app.ManifestVM{Name: "a", Image: "b"}}
	if err := m.Validate(); err != nil {
		t.Fatalf("manifest without the field: %v", err)
	}
	m.VM.StopGraceSec = 9999
	if err := m.Validate(); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("manifest with a bad grace = %v", err)
	}
}

func TestStop_ForceKillsAtOnce(t *testing.T) {
	for _, async := range []bool{false, true} {
		e := newStopEnv(t)
		id := e.run(domain.CreateVMParams{StopGraceSec: 3600})
		if err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{Force: true, Async: async}); err != nil {
			t.Fatalf("async=%v: force stop: %v", async, err)
		}
		vm := e.waitStopped(id)
		e.wantCounts(0, 1) // no stop signal, killed without the clock moving
		if vm.ExitReason != domain.ExitReasonStopped || vm.Draining() || !vm.StopHold {
			t.Fatalf("async=%v: vm after force stop = %+v", async, vm)
		}
	}
}

func TestStop_ForceCutsDrainShort(t *testing.T) {
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	e.drain(id, 1800)
	// The drain's deadline is 30 minutes away and the clock never moves.
	if err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatalf("force stop: %v", err)
	}
	e.wantCounts(1, 1)
	if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.StopHold {
		t.Fatalf("vm after force stop = %+v", vm)
	}
}

func TestStop_FailedRuntimeStopIsNotJoinedForever(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	// A runtime whose bounded cleanup gave up on a wedged guest.
	e.rt.killErr = fmt.Errorf("delete task %s: %w", id, context.DeadlineExceeded)
	e.drain(id, 1800)
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("force stop = %v, want the runtime's deadline error", err)
	}
	if vm := e.get(id); vm.State != domain.VMStateRunning || vm.Draining() {
		t.Fatalf("vm after failed stop = %+v", vm)
	}
	// The failed stop left the map: a new stop starts afresh instead of
	// joining it, and succeeds once the runtime does.
	e.rt.killErr = nil
	stopped := make(chan error, 1)
	go func() { stopped <- e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}) }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("second force stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second stop joined the failed one")
	}
	e.wantCounts(1, 2)
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("vm after second stop = %+v", vm)
	}
}

func TestStop_ForceWithGraceRejected(t *testing.T) {
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	err := e.svc.StopVMWithOptions(context.Background(), id, app.StopVMOptions{Force: true, GraceSec: new(5)})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want validation error", err)
	}
	e.wantCounts(0, 0)
}
