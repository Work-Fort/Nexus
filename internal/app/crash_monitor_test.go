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
)

// crashRuntime is a crashingRuntime whose starts and creates can be made to
// fail or block.
type crashRuntime struct {
	*crashingRuntime
	hmu      sync.Mutex
	startFn  func(ctx context.Context, id string) error // runs before a start
	createFn func()
	starts   map[string]int // successful starts per VM
}

func (r *crashRuntime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	r.hmu.Lock()
	fn := r.startFn
	r.hmu.Unlock()
	if fn != nil {
		if err := fn(ctx, id); err != nil {
			return err
		}
	}
	if err := r.crashingRuntime.Start(ctx, id, opts...); err != nil {
		return err
	}
	r.hmu.Lock()
	r.starts[id]++
	r.hmu.Unlock()
	return nil
}

func (r *crashRuntime) Create(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	r.hmu.Lock()
	fn := r.createFn
	r.hmu.Unlock()
	if fn != nil {
		fn()
	}
	return r.crashingRuntime.Create(ctx, id, image, runtime, opts...)
}

func (r *crashRuntime) onStart(fn func(ctx context.Context, id string) error) {
	r.hmu.Lock()
	r.startFn = fn
	r.hmu.Unlock()
}

type crashEnv struct {
	*stopEnv
	cr          *crashRuntime
	stopMonitor context.CancelFunc
}

func newCrashEnv(t *testing.T) *crashEnv {
	return newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {})
}

// newCrashEnvWith starts exactly one crash monitor on the runtime's events; a
// second one would steal them. Pass service options in opts instead of
// replacing the service afterwards.
func newCrashEnvWith(t *testing.T, net domain.Network, configure func(*app.VMServiceConfig), opts ...func(*app.VMService)) *crashEnv {
	e := newStopEnv(t)
	configure(&e.cfg)
	cr := &crashRuntime{
		crashingRuntime: &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{})},
		starts:          map[string]int{},
	}
	opts = append([]func(*app.VMService){app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after)}, opts...)
	e.svc = app.NewVMService(e.store, cr, net, opts...)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.svc.StartCrashMonitor(ctx)
	return &crashEnv{stopEnv: e, cr: cr, stopMonitor: cancel}
}

func (e *crashEnv) runAlways(name string, strategy domain.RestartStrategy) string {
	e.t.Helper()
	return e.run(domain.CreateVMParams{Name: name, MemoryMiB: 512, RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: strategy})
}

// crash makes VM id exit by itself and delivers the event.
func (e *crashEnv) crash(id string) {
	e.t.Helper()
	e.rt.exit(id)
	e.deliver(id)
	eventually(e.t, "exit to be handled", e.svc.ExitsHandled)
}

func (e *crashEnv) deliver(id string) {
	e.t.Helper()
	timeout := time.After(5 * time.Second)
	select {
	case e.cr.events <- id:
	case <-timeout:
		e.t.Fatal("the crash monitor is blocked")
	}
	select {
	case <-e.cr.seen:
	case <-timeout:
		e.t.Fatal("the crash monitor is blocked")
	}
}

func (e *crashEnv) starts(id string) int {
	e.cr.hmu.Lock()
	defer e.cr.hmu.Unlock()
	return e.cr.starts[id]
}

// wantRestartAfter checks that VM id is started again once d has passed, and
// no sooner.
func (e *crashEnv) wantRestartAfter(id string, d time.Duration) {
	e.t.Helper()
	before := e.starts(id)
	e.clock.advance(d - time.Millisecond)
	if n := e.starts(id); n != before {
		e.t.Fatalf("vm restarted before %v had passed", d)
	}
	e.clock.advance(time.Millisecond)
	if n := e.starts(id); n != before+1 || e.get(id).State != domain.VMStateRunning {
		e.t.Fatalf("vm not restarted after %v: starts %d -> %d, %+v", d, before, n, e.get(id))
	}
}

// wantNoRestart checks that VM id stays down for good.
func (e *crashEnv) wantNoRestart(id string) {
	e.t.Helper()
	before := e.starts(id)
	e.clock.advance(time.Hour)
	if n := e.starts(id); n != before {
		e.t.Fatalf("vm was restarted: %+v", e.get(id))
	}
}

func TestCrashRestart_DelayDoesNotHoldUpOtherVMs(t *testing.T) {
	e := newCrashEnv(t)
	slow := e.runAlways("slow", domain.RestartStrategyFixed)
	fast := e.runAlways("fast", domain.RestartStrategyImmediate)
	once := e.run(domain.CreateVMParams{Name: "once"})

	e.crash(slow)
	e.crash(fast)
	eventually(t, "the other vm to restart", func() bool { return e.get(fast).State == domain.VMStateRunning })
	e.crash(once)
	if vm := e.get(once); vm.State != domain.VMStateStopped || vm.ExitReason != domain.ExitReasonCrashed {
		t.Fatalf("exit not recorded: %+v", vm)
	}
	e.wantRestartAfter(slow, 5*time.Second)
}

func TestCrashRestart_SlowStartDoesNotHoldUpOtherVMs(t *testing.T) {
	e := newCrashEnv(t)
	slow := e.runAlways("slow", domain.RestartStrategyImmediate)
	once := e.run(domain.CreateVMParams{Name: "once"})
	release := make(chan struct{})
	e.cr.onStart(func(context.Context, string) error { <-release; return nil })
	e.crash(slow)
	e.crash(once)
	if vm := e.get(once); vm.State != domain.VMStateStopped {
		t.Fatalf("exit not recorded: %+v", vm)
	}
	close(release)
	eventually(t, "slow vm to restart", func() bool { return e.get(slow).State == domain.VMStateRunning })
}

func TestCrashRestart_BackoffGrowsToCapAndResets(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyBackoff)
	for _, sec := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
		e.clock.advance(29 * time.Second) // up, but not for long enough
		e.crash(id)
		e.wantRestartAfter(id, time.Duration(sec)*time.Second)
	}
	e.clock.advance(30 * time.Second)
	e.crash(id)
	e.wantRestartAfter(id, time.Second)
}

// An explicit start counts as the VM's last start, too.
func TestCrashRestart_BackoffMeasuredFromExplicitStart(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyBackoff)
	e.crash(id)
	e.wantRestartAfter(id, time.Second)
	e.rt.setRunning(id, false) // so that the stop need not wait
	if err := e.svc.StopVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(time.Hour)
	if err := e.svc.StartVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.crash(id)
	e.wantRestartAfter(id, 2*time.Second)
}

func TestCrashRestart_FailedRestartIsRetried(t *testing.T) {
	for _, tc := range []struct {
		strategy domain.RestartStrategy
		delays   []time.Duration // before each attempt; the first two fail
	}{
		{domain.RestartStrategyImmediate, []time.Duration{0, time.Second, time.Second}},
		{domain.RestartStrategyFixed, []time.Duration{5 * time.Second, 5 * time.Second, 5 * time.Second}},
		{domain.RestartStrategyBackoff, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}},
	} {
		t.Run(string(tc.strategy), func(t *testing.T) {
			e := newCrashEnv(t)
			id := e.runAlways("vm", tc.strategy)
			var mu sync.Mutex
			attempts := 0
			count := func() int { mu.Lock(); defer mu.Unlock(); return attempts }
			e.cr.onStart(func(context.Context, string) error {
				mu.Lock()
				defer mu.Unlock()
				if attempts++; attempts <= 2 {
					return errors.New("boom")
				}
				return nil
			})
			e.crash(id)
			for i, d := range tc.delays[:2] {
				if d > 0 {
					e.clock.advance(d - time.Millisecond)
					if n := count(); n != i {
						t.Fatalf("attempt %d came early", n)
					}
					e.clock.advance(time.Millisecond)
				}
				eventually(t, "failed attempt and its retry", func() bool { return count() == i+1 && e.clock.next() == tc.delays[i+1] })
				if vm := e.get(id); vm.State != domain.VMStateStopped || vm.ExitReason != domain.ExitReasonCrashed {
					t.Fatalf("vm after failed restart = %+v", vm)
				}
			}
			e.wantRestartAfter(id, tc.delays[2])
			e.wantNoRestart(id)
		})
	}
}

// failingNetwork refuses to set up a network while fail is set.
type failingNetwork struct {
	cni.NoopNetwork
	mu   sync.Mutex
	fail bool
}

func (n *failingNetwork) set(fail bool) { n.mu.Lock(); n.fail = fail; n.mu.Unlock() }

func (n *failingNetwork) Setup(context.Context, string, ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fail {
		return nil, errors.New("no network")
	}
	return &domain.NetworkInfo{IP: "10.0.0.2", NetNSPath: "/run/netns/x"}, nil
}

func TestCrashRestart_FailedNetworkRefreshIsRetried(t *testing.T) {
	net := &failingNetwork{}
	e := newCrashEnvWith(t, net, func(c *app.VMServiceConfig) { c.DefaultRuntime = "io.containerd.kata.v2" })
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	net.set(true)
	e.crash(id)
	e.clock.advance(5 * time.Second)
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("vm = %+v", vm)
	}
	net.set(false)
	e.wantRestartAfter(id, 5*time.Second)
}

func TestCrashRestart_CancelledThroughAPI(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		do   func(e *crashEnv, id string) error
		want domain.VMState // "" when the VM is gone
	}{
		{"stop", func(e *crashEnv, id string) error { return e.svc.StopVM(ctx, id) }, domain.VMStateStopped},
		{"async stop", func(e *crashEnv, id string) error {
			return e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: true})
		}, domain.VMStateStopped},
		{"start", func(e *crashEnv, id string) error { return e.svc.StartVM(ctx, id) }, domain.VMStateRunning},
		{"delete", func(e *crashEnv, id string) error { return e.svc.DeleteVM(ctx, id) }, ""},
		{"update image", func(e *crashEnv, id string) error { _, err := e.svc.UpdateImage(ctx, id, "new"); return err }, domain.VMStateStopped},
		{"update resources", func(e *crashEnv, id string) error {
			_, err := e.svc.UpdateResources(ctx, id, new(2), nil)
			return err
		}, domain.VMStateStopped},
		{"update shares", func(e *crashEnv, id string) error {
			_, err := e.svc.UpdateShares(ctx, id, nil)
			return err
		}, domain.VMStateStopped},
		{"policy change", func(e *crashEnv, id string) error {
			_, err := e.svc.UpdateRestartPolicy(ctx, id, domain.RestartPolicyOnBoot, domain.RestartStrategyFixed)
			return err
		}, domain.VMStateStopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCrashEnv(t)
			id := e.runAlways("vm", domain.RestartStrategyFixed)
			e.crash(id)
			if err := tc.do(e, id); err != nil {
				t.Fatal(err)
			}
			e.wantNoRestart(id)
			if tc.want == "" {
				if _, err := e.svc.GetVM(ctx, id); !errors.Is(err, domain.ErrNotFound) {
					t.Fatalf("get = %v", err)
				}
			} else if vm := e.get(id); vm.State != tc.want {
				t.Fatalf("vm = %+v, want %s", vm, tc.want)
			}
		})
	}
}

// A stop also cancels the retry of a restart that failed.
func TestCrashRestart_StopCancelsRetry(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.cr.onStart(func(context.Context, string) error { return errors.New("boom") })
	e.crash(id)
	e.clock.advance(5 * time.Second)
	e.cr.onStart(nil)
	if err := e.svc.StopVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.wantNoRestart(id)
}

// An explicit start that fails leaves the pending restart to try again.
func TestCrashRestart_SurvivesFailedExplicitStart(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.crash(id)
	e.cr.onStart(func(context.Context, string) error { return errors.New("boom") })
	if err := e.svc.StartVM(context.Background(), id); err == nil {
		t.Fatal("want error")
	}
	e.cr.onStart(nil)
	e.wantRestartAfter(id, 5*time.Second)
}

func TestCrashRestart_UsesCurrentSettings(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.crash(id)
	if _, err := e.svc.UpdateEnv(context.Background(), id, map[string]string{"A": "new"}); err != nil {
		t.Fatal(err)
	}
	e.wantRestartAfter(id, 5*time.Second)
	e.rt.mu.Lock()
	env := e.rt.lastStartEnv
	e.rt.mu.Unlock()
	if want := []string{"A=new", domain.VMIDEnvKey + "=" + id}; !slices.Equal(env, want) {
		t.Fatalf("env = %v, want the current one %v", env, want)
	}
}

// A restart that comes due while the image is replaced must not start the VM.
func TestCrashRestart_NotDuringImageUpdate(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.crash(id)
	creating, release := make(chan struct{}), make(chan struct{})
	e.cr.hmu.Lock()
	e.cr.createFn = func() { close(creating); <-release }
	e.cr.hmu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := e.svc.UpdateImage(context.Background(), id, "new"); done <- err }()
	<-creating
	before := e.starts(id)
	advanced := make(chan struct{})
	go func() { e.clock.advance(5 * time.Second); close(advanced) }()
	started := make(chan error, 1)
	go func() { started <- e.svc.StartVM(context.Background(), id) }()
	select {
	case err := <-started:
		t.Fatalf("vm started during the image update: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	if n := e.starts(id); n != before {
		t.Fatal("vm restarted during the image update")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-advanced
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if n := e.starts(id); n != before+1 {
		t.Fatalf("starts = %d, want only the explicit one", n-before)
	}
}

// A VM that exits before its start was recorded is restarted, not left running
// in the store with no task.
func TestCrashRestart_ExitDuringStart(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.crash(id)
	inStart, release := make(chan struct{}), make(chan struct{})
	e.cr.onStart(func(context.Context, string) error { close(inStart); <-release; return nil })
	advanced := make(chan struct{})
	go func() { e.clock.advance(5 * time.Second); close(advanced) }()
	<-inStart
	e.cr.onStart(nil)
	e.deliver(id)
	// The event waits for the start; by then the new task is gone.
	e.rt.smu.Lock()
	e.rt.startedHook = func() { e.rt.setRunning(id, false) }
	e.rt.smu.Unlock()
	close(release)
	<-advanced
	eventually(t, "exit to be handled", e.svc.ExitsHandled)
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("exit lost: %+v", vm)
	}
	e.rt.smu.Lock()
	e.rt.startedHook = nil
	e.rt.smu.Unlock()
	e.wantRestartAfter(id, 5*time.Second)
}

// The exit event of an earlier task must not bring down a VM started since.
func TestCrashMonitor_IgnoresExitOfEarlierTask(t *testing.T) {
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.deliver(id)
	eventually(t, "exit to be handled", e.svc.ExitsHandled)
	if vm := e.get(id); vm.State != domain.VMStateRunning || vm.ExitReason != "" {
		t.Fatalf("running vm recorded as exited: %+v", vm)
	}
}

func TestCrashRestart_DaemonShutdown(t *testing.T) {
	t.Run("cancels pending", func(t *testing.T) {
		e := newCrashEnv(t)
		id := e.runAlways("vm", domain.RestartStrategyFixed)
		e.crash(id)
		e.svc.Shutdown(context.Background())
		e.wantNoRestart(id)
	})
	t.Run("monitor stop cancels pending", func(t *testing.T) {
		e := newCrashEnv(t)
		id := e.runAlways("vm", domain.RestartStrategyFixed)
		e.crash(id)
		e.stopMonitor()
		e.wantNoRestart(id)
	})
	for _, detach := range []bool{true, false} {
		name, want := "waits for running, then stops the vm", domain.VMStateStopped
		if detach {
			name, want = "waits for running, detached", domain.VMStateRunning
		}
		t.Run(name, func(t *testing.T) {
			e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(c *app.VMServiceConfig) { c.DetachOnShutdown = detach })
			id := e.runAlways("vm", domain.RestartStrategyImmediate)
			starting, release := make(chan struct{}), make(chan struct{})
			e.cr.onStart(func(ctx context.Context, _ string) error {
				close(starting)
				<-release
				return ctx.Err()
			})
			e.crash(id)
			<-starting
			e.stopMonitor()
			done := make(chan struct{})
			go func() { e.svc.Shutdown(context.Background()); close(done) }()
			select {
			case <-done:
				t.Fatal("shutdown did not wait for the running restart")
			case <-time.After(20 * time.Millisecond):
			}
			close(release)
			<-done
			if vm := e.get(id); vm.State != want || e.starts(id) != 2 {
				t.Fatalf("vm = %+v, starts = %d; want %s", vm, e.starts(id), want)
			}
		})
	}
	t.Run("cuts off a hung restart", func(t *testing.T) {
		e := newCrashEnv(t)
		id := e.runAlways("vm", domain.RestartStrategyImmediate)
		starting := make(chan struct{})
		e.cr.onStart(func(ctx context.Context, _ string) error { close(starting); <-ctx.Done(); return ctx.Err() })
		e.crash(id)
		<-starting
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.svc.Shutdown(ctx)
		e.wantNoRestart(id)
	})
}

func TestCrashMonitor_ExitDiagnosis(t *testing.T) {
	low := func(p *memProbe) { p.shm.AvailableBytes = gib }
	for _, tc := range []struct {
		name    string
		runtime string
		ev      domain.ExitEvent
		probe   func(*memProbe)
		reason  string
		detail  string   // exact, unless want is set
		want    []string // substrings
	}{
		{name: "oom", runtime: runcRT, ev: domain.ExitEvent{ExitCode: 137, OOMKilled: true, Detail: "host cgroup oom_kill"},
			reason: domain.ExitReasonOOMKilled, detail: "host cgroup oom_kill"},
		{name: "kata oom", runtime: kataRT, ev: domain.ExitEvent{ExitCode: 255, OOMKilled: true, Detail: "containerd task OOM event"},
			probe: low, reason: domain.ExitReasonOOMKilled, detail: "containerd task OOM event"},
		{name: "kata lost", runtime: kataRT, ev: domain.ExitEvent{ExitCode: 255},
			reason: domain.ExitReasonRuntimeLost, detail: "exit status unknown: the VMM, guest agent or shim may have died"},
		{name: "kata lost, shm low", runtime: kataRT, ev: domain.ExitEvent{ExitCode: 255, RuntimeLost: true, Detail: "shim\nis gone"}, probe: low,
			reason: domain.ExitReasonRuntimeLost, want: []string{"/dev/shm", "1.0 GB of 32.0 GB available", "; shim is gone"}},
		{name: "kata lost, shm unreadable", runtime: kataRT, ev: domain.ExitEvent{ExitCode: 255, Detail: "shim is gone"},
			probe:  func(p *memProbe) { p.shmErr = errors.New("missing") },
			reason: domain.ExitReasonRuntimeLost, detail: "shim is gone"},
		{name: "kata lost, long error, shm low", runtime: kataRT, probe: low,
			ev:     domain.ExitEvent{ExitCode: 255, RuntimeLost: true, Detail: strings.Repeat("x", 4096)},
			reason: domain.ExitReasonRuntimeLost, want: []string{"/dev/shm", "xxx..."}},
		{name: "runc lost", runtime: runcRT, ev: domain.ExitEvent{ExitCode: 255, RuntimeLost: true, Detail: "shim is gone"}, probe: low,
			reason: domain.ExitReasonRuntimeLost, detail: "shim is gone"},
		{name: "runc process exited 255", runtime: runcRT, ev: domain.ExitEvent{ExitCode: 255}, reason: domain.ExitReasonCrashed},
		{name: "kata process crashed", runtime: kataRT, ev: domain.ExitEvent{ExitCode: 254}, probe: low, reason: domain.ExitReasonCrashed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := roomyProbe()
			e := newStopEnv(t)
			cr := &crashRuntime{
				crashingRuntime: &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{}),
					next: func(id string) domain.ExitEvent { ev := tc.ev; ev.ContainerID = id; return ev }},
				starts: map[string]int{},
			}
			// Headroom checks off: low /dev/shm is still reported.
			e.svc = app.NewVMService(e.store, cr, &cni.NoopNetwork{}, app.WithConfig(e.cfg),
				app.WithStopClock(e.clock.now, e.clock.after), app.WithHostMemory(p, app.HeadroomConfig{}))
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			e.svc.StartCrashMonitor(ctx)
			env := &crashEnv{stopEnv: e, cr: cr, stopMonitor: cancel}
			id := e.run(domain.CreateVMParams{Name: "vm", Runtime: tc.runtime,
				RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed})
			events, unsubscribe := e.svc.SubscribeEvents()
			defer unsubscribe()
			if tc.probe != nil {
				tc.probe(p)
			}

			env.crash(id)
			vm := e.get(id)
			if vm.State != domain.VMStateStopped || vm.LastExitCode == nil || *vm.LastExitCode != int(tc.ev.ExitCode) || vm.ExitReason != tc.reason {
				t.Fatalf("after exit: %+v", vm)
			}
			if tc.want == nil && vm.ExitDetail != tc.detail {
				t.Errorf("detail = %q, want %q", vm.ExitDetail, tc.detail)
			}
			for _, want := range tc.want {
				if !strings.Contains(vm.ExitDetail, want) {
					t.Errorf("detail %q lacks %q", vm.ExitDetail, want)
				}
			}
			if len(vm.ExitDetail) > domain.MaxExitDetail {
				t.Errorf("detail has %d bytes", len(vm.ExitDetail))
			}
			if ev := <-events; ev.Type != app.VMEventExited || ev.Reason != tc.reason || ev.ExitDetail != vm.ExitDetail {
				t.Errorf("event = %+v", ev)
			}

			// Every reason is an unexpected exit to the restart policy.
			env.wantRestartAfter(id, 5*time.Second)
			if err := e.store.RecordExit(ctx, id, nil, domain.ExitReasonRuntimeLost, "gone", time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.StartVM(ctx, id); err != nil {
				t.Fatal(err)
			}
			if vm := e.get(id); vm.ExitReason != "" || vm.ExitDetail != "" || vm.LastExitCode != nil {
				t.Errorf("after start: %+v", vm)
			}
		})
	}
}
