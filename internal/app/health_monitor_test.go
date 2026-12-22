// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// answer is what a fake check does. The zero value is healthy.
type answer struct {
	code int
	err  error
	hang bool // answer only once the check's context ends
}

var (
	healthy = answer{}
	broken  = answer{code: 1}
	silent  = answer{hang: true}
	noExec  = answer{err: errors.New("executable file not found")}
)

// healthRuntime answers command checks as told.
type healthRuntime struct {
	*crashRuntime
	pmu     sync.Mutex
	next    answer
	probes  int
	running int
	overlap bool
	taskErr error
	// gate, if set, blocks the next check until it is closed, whatever its context.
	gate     chan struct{}
	watchers sync.WaitGroup
}

func (r *healthRuntime) WatchExits(ctx context.Context, cb func(domain.ExitEvent)) error {
	defer r.watchers.Done()
	return r.crashRuntime.WatchExits(ctx, cb)
}

func (r *healthRuntime) ExecStream(ctx context.Context, _ string, _ []string, stdout, stderr io.Writer) (int, error) {
	r.pmu.Lock()
	a, gate := r.next, r.gate
	r.running++
	r.overlap = r.overlap || r.running > 1 || stdout != nil || stderr != nil
	r.pmu.Unlock()
	defer func() {
		r.pmu.Lock()
		r.running--
		r.probes++
		r.pmu.Unlock()
	}()
	if gate != nil {
		<-gate
	}
	if a.hang {
		<-ctx.Done()
		return -1, ctx.Err()
	}
	return a.code, a.err
}

func (r *healthRuntime) TaskRunning(ctx context.Context, id string) (bool, error) {
	r.pmu.Lock()
	err := r.taskErr
	r.pmu.Unlock()
	if err != nil {
		return false, err
	}
	return r.crashRuntime.TaskRunning(ctx, id)
}

func (r *healthRuntime) set(f func()) { r.pmu.Lock(); f(); r.pmu.Unlock() }

type healthEnv struct {
	*crashEnv
	hr     *healthRuntime
	events <-chan app.VMEvent
	stop   context.CancelFunc
}

func newHealthEnv(t *testing.T, opts ...func(*app.VMService)) *healthEnv {
	se := newStopEnv(t)
	se.opts = opts
	cr := &crashRuntime{
		crashingRuntime: &crashingRuntime{stopRuntime: se.rt, events: make(chan string), seen: make(chan struct{})},
		starts:          map[string]int{},
	}
	e := &healthEnv{crashEnv: &crashEnv{stopEnv: se, cr: cr}, hr: &healthRuntime{crashRuntime: cr}}
	// A signalled VM exits at once.
	e.rt.signalFn = func() error {
		e.rt.mu.Lock()
		ids := []string{}
		for id, up := range e.rt.containers {
			if up {
				ids = append(ids, id)
			}
		}
		e.rt.mu.Unlock()
		for _, id := range ids {
			if e.get(id).DrainDeadline != nil {
				e.rt.exit(id)
			}
		}
		return nil
	}
	e.bootHealth()
	return e
}

// bootHealth replaces the service, as a new daemon process would.
func (e *healthEnv) bootHealth() {
	opts := append([]func(*app.VMService){app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after)}, e.opts...)
	e.svc = app.NewVMService(e.store, e.hr, &cni.NoopNetwork{}, opts...)
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(cancel)
	// Waits, so that the old process can't take an exit event from the new one.
	e.stop = func() { cancel(); e.hr.watchers.Wait() }
	e.hr.watchers.Add(1)
	e.events, _ = e.svc.SubscribeEvents()
	e.svc.RestoreVMs(ctx)
	e.svc.StartCrashMonitor(ctx)
	e.svc.StartHealthMonitor(ctx)
}

// testCheck: every 10s, 1s timeout, failures count from 20s, 3 failures or 60s
// of timeouts, 2 restarts.
func testCheck() *domain.HealthCheck {
	return &domain.HealthCheck{Command: []string{"check"}, IntervalSec: 10, TimeoutSec: 1, StartPeriodSec: 15,
		FailureThreshold: 3, TimeoutThresholdSec: 60, MaxRestarts: 2}
}

func (e *healthEnv) runChecked(c *domain.HealthCheck) string {
	e.t.Helper()
	return e.run(domain.CreateVMParams{HealthCheck: c})
}

// check lets one interval pass and the check that follows answer a.
func (e *healthEnv) check(a answer) {
	e.t.Helper()
	var n int
	e.hr.set(func() { e.hr.next, n = a, e.hr.probes })
	e.clock.advance(10 * time.Second)
	if a.hang {
		eventually(e.t, "check to begin", func() bool {
			e.hr.pmu.Lock()
			defer e.hr.pmu.Unlock()
			return e.hr.running == 1
		})
		e.clock.advance(time.Second)
	}
	eventually(e.t, "check to end", func() bool {
		e.hr.pmu.Lock()
		defer e.hr.pmu.Unlock()
		return e.hr.probes > n
	})
	eventually(e.t, "result to be handled", e.svc.HealthIdle)
}

func (e *healthEnv) checks(as ...answer) {
	e.t.Helper()
	for _, a := range as {
		e.check(a)
	}
}

func times(n int, a answer) (out []answer) {
	for range n {
		out = append(out, a)
	}
	return out
}

func (e *healthEnv) wantStarts(id string, n int) {
	e.t.Helper()
	if got := e.starts(id); got != n {
		e.t.Fatalf("starts = %d, want %d; health %+v", got, n, e.get(id).Health)
	}
}

func (e *healthEnv) eventTypes() (out []string) {
	for {
		select {
		case ev := <-e.events:
			typ := ev.Type
			if typ == app.VMEventGaveUp {
				typ += ":" + ev.Reason
			}
			out = append(out, typ)
		default:
			return out
		}
	}
}

func TestHealth_OffByDefault(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(nil)
	e.hr.set(func() { e.hr.next = broken })
	e.clock.advance(time.Hour)
	if vm := e.get(id); e.hr.probes != 0 || vm.Health != (domain.HealthStatus{}) || vm.HealthState() != "" {
		t.Fatalf("probes = %d, vm = %+v", e.hr.probes, vm)
	}
}

func TestHealth_RestartsAfterFailures(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	if st := e.get(id).HealthState(); st != domain.HealthStateStarting {
		t.Fatalf("state = %q", st)
	}
	e.checks(broken)         // in the start period
	e.checks(broken, broken) // one short of the threshold
	e.checks(healthy)        // resets
	if st := e.get(id).HealthState(); st != domain.HealthStateHealthy {
		t.Fatalf("state = %q", st)
	}
	e.checks(broken, broken)
	if vm := e.get(id); vm.HealthState() != domain.HealthStateHealthy || vm.Health.LastFailure != "exit code 1" || vm.Health.LastFailureAt.IsZero() {
		t.Fatalf("health = %+v", vm.Health)
	}
	e.wantStarts(id, 1)
	e.checks(broken)
	e.wantStarts(id, 2)
	e.wantCounts(1, 0) // an orderly stop

	vm := e.get(id)
	if vm.State != domain.VMStateRunning || vm.HealthState() != domain.HealthStateStarting || vm.Health.Restarts != 1 ||
		vm.Health.Restarting || vm.ExitReason != "" || vm.DrainDeadline != nil {
		t.Fatalf("vm after restart = %+v", vm)
	}
	if got, want := e.eventTypes(), []string{"healthy", "unhealthy", "health_restart"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if c := e.svc.VMRestartCounts(id); c.Health != 1 || c.Exit != 0 {
		t.Fatalf("counts = %+v", c)
	}
}

// The threshold for timeouts is time, not a number of checks. Here the first
// timeout ends after 1s and each other one 11s later, so the sixth ends at 56s
// and the seventh at 67s.
func TestHealth_TimeoutsHaveTheirOwnThreshold(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.checks(healthy)
	e.checks(times(6, silent)...)
	e.wantStarts(id, 1)
	e.checks(healthy) // one answer is enough to begin again
	e.checks(times(6, silent)...)
	e.wantStarts(id, 1)
	if h := e.get(id).Health; h.State != domain.HealthStateHealthy || h.LastFailure != "no answer within 1s" {
		t.Fatalf("health = %+v", h)
	}
	e.checks(silent)
	e.wantStarts(id, 2)
	e.checks(healthy, healthy, healthy)
	e.wantStarts(id, 2)
}

// A check that ignores its timeout holds up the next one; they never overlap.
// A healthy answer counts even if it comes late.
func TestHealth_LateAnswer(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.checks(healthy)
	e.checks(times(6, silent)...)

	gate := make(chan struct{})
	e.hr.set(func() { e.hr.gate, e.hr.next = gate, healthy })
	e.clock.advance(10 * time.Second)
	eventually(t, "check to begin", func() bool { e.hr.pmu.Lock(); defer e.hr.pmu.Unlock(); return e.hr.running == 1 })
	e.clock.advance(time.Hour)
	e.clock.advance(time.Hour)
	e.hr.set(func() { e.hr.gate = nil })
	close(gate)
	eventually(t, "late answer", e.svc.HealthIdle)
	e.checks(times(6, silent)...)
	e.wantStarts(id, 1)
	if e.hr.overlap {
		t.Fatal("checks overlapped, or captured output")
	}
}

func TestHealth_MixedFailuresAndTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []answer
	}{
		{"alternating reaches the failure threshold", []answer{broken, silent, broken, silent, broken}},
		{"mostly timeouts reaches the timeout threshold", []answer{silent, broken, silent, silent, broken, silent, silent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHealthEnv(t)
			id := e.runChecked(testCheck())
			e.checks(healthy)
			last := len(tc.answers) - 1
			e.checks(tc.answers[:last]...)
			e.wantStarts(id, 1)
			e.checks(tc.answers[last])
			e.wantStarts(id, 2)
		})
	}
}

// Not being able to check is never the VM's fault, and the time it takes does
// not count as silence of the VM.
func TestHealth_SetupErrorsNeverRestart(t *testing.T) {
	restricted := testCheck()
	restricted.FailureExitCodes = []int{1}
	for _, tc := range []struct {
		name  string
		check *domain.HealthCheck
		a     answer
	}{
		{"exec error", testCheck(), noExec},
		{"not found by a shell", testCheck(), answer{code: 127}},
		{"not executable by a shell", testCheck(), answer{code: 126}},
		{"unlisted exit code", restricted, answer{code: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHealthEnv(t)
			id := e.runChecked(tc.check)
			e.checks(healthy, silent)
			e.checks(times(20, tc.a)...)
			vm := e.get(id)
			if vm.HealthState() != domain.HealthStateError || vm.Health.LastError == "" {
				t.Fatalf("health = %+v", vm.Health)
			}
			e.checks(silent, broken)
			e.wantStarts(id, 1)
			e.checks(healthy)
			if h := e.get(id).Health; h.State != domain.HealthStateHealthy || h.LastError != "" {
				t.Fatalf("health = %+v", h)
			}
			if got, want := e.eventTypes(), []string{"healthy", "health_error", "healthy"}; !reflect.DeepEqual(got, want) {
				t.Fatalf("events = %v, want %v", got, want)
			}
		})
	}
	t.Run("runtime does not answer", func(t *testing.T) {
		e := newHealthEnv(t)
		id := e.runChecked(testCheck())
		e.hr.set(func() { e.hr.taskErr = errors.New("no runtime") })
		for range 20 {
			e.clock.advance(10 * time.Second)
			eventually(t, "result to be handled", e.svc.HealthIdle)
		}
		if h := e.get(id).Health; h.State != domain.HealthStateError {
			t.Fatalf("health = %+v", h)
		}
		e.wantStarts(id, 1)
	})
}

func TestHealth_BackoffGiveUpAndRecovery(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.checks(healthy)
	e.checks(times(3, broken)...)
	e.wantStarts(id, 2)

	// The next one waits until the VM has been up for 5 minutes.
	e.checks(times(29, broken)...)
	e.wantStarts(id, 2)
	e.checks(broken)
	e.wantStarts(id, 3)

	// Still broken after the last one: left running.
	e.eventTypes()
	e.checks(times(5, broken)...)
	vm := e.get(id)
	if !vm.Health.GaveUp || vm.State != domain.VMStateRunning || vm.HealthState() != domain.HealthStateUnhealthy || vm.Health.Restarts != 2 {
		t.Fatalf("vm = %+v", vm)
	}
	e.checks(times(200, broken)...)
	e.wantStarts(id, 3)
	if got, want := e.eventTypes(), []string{"unhealthy", "gave_up:health"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}

	// A daemon restart does not forget that.
	e.stop()
	e.svc.Shutdown(context.Background())
	e.bootHealth()
	e.checks(times(60, broken)...)
	e.wantStarts(id, 3)

	// Ten healthy minutes do.
	e.checks(times(60, healthy)...)
	if h := e.get(id).Health; !h.GaveUp || h.Restarts != 2 {
		t.Fatalf("forgot too early: %+v", h)
	}
	e.checks(healthy)
	if h := e.get(id).Health; h.GaveUp || h.Restarts != 0 {
		t.Fatalf("health = %+v", h)
	}
	e.checks(times(3, broken)...)
	e.wantStarts(id, 4)
}

func TestHealth_ExplicitStartResets(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	c := testCheck()
	c.MaxRestarts = 1
	id := e.runChecked(c)
	e.checks(healthy)
	e.checks(times(3, broken)...)
	e.checks(times(5, broken)...)
	if !e.get(id).Health.GaveUp {
		t.Fatal("did not give up")
	}
	if err := e.svc.StopVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if st := e.get(id).HealthState(); st != "" {
		t.Fatalf("stopped vm has state %q", st)
	}
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if h := e.get(id).Health; h != (domain.HealthStatus{}) {
		t.Fatalf("health = %+v", h)
	}
	e.checks(healthy)
	e.checks(times(3, broken)...)
	e.wantStarts(id, 4)
}

// slowStop makes the VM ignore its stop signal.
func (e *healthEnv) slowStop() { e.rt.signalFn = nil }

// beginRestart makes VM id fail until its health restart is waiting for it to
// exit.
func (e *healthEnv) beginRestart(id string) {
	e.t.Helper()
	e.slowStop()
	e.checks(healthy, broken, broken)
	e.hr.set(func() { e.hr.next = broken })
	e.clock.advance(10 * time.Second)
	eventually(e.t, "stop signal", func() bool { s, _ := e.rt.counts(); return s == 1 })
	if vm := e.get(id); !vm.Draining() || !vm.Health.Restarting {
		e.t.Fatalf("vm = %+v", vm)
	}
}

func TestHealth_RestartUsesGracePeriod(t *testing.T) {
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), StopGraceSec: 300})
	e.beginRestart(id)
	e.clock.advance(299 * time.Second)
	e.wantCounts(1, 0)
	e.wantStarts(id, 1)
	e.clock.advance(time.Second)
	eventually(t, "restart", func() bool { return e.starts(id) == 2 && e.get(id).State == domain.VMStateRunning })
	e.wantCounts(1, 1)
}

// Whoever stops or deletes a VM during its health restart gets what they asked for.
func TestHealth_RestartOverriddenThroughAPI(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		do   func(e *healthEnv, id string) error
	}{
		{"stop", func(e *healthEnv, id string) error { return e.svc.StopVM(ctx, id) }},
		{"async stop", func(e *healthEnv, id string) error {
			return e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: true})
		}},
		{"delete", func(e *healthEnv, id string) error { return e.svc.DeleteVM(ctx, id) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHealthEnv(t)
			id := e.runChecked(testCheck())
			e.beginRestart(id)
			done := make(chan error, 1)
			go func() { done <- tc.do(e, id) }()
			eventually(t, "restart to be cancelled", func() bool {
				vm, err := e.store.Get(ctx, id)
				return err != nil || !vm.Health.Restarting
			})
			e.rt.exit(id)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			eventually(t, "stop to finish", func() bool { return !e.svc.Stopping(id) })
			e.wantNoRestart2(id)
			e.stop()
			e.svc.Shutdown(ctx)
			e.bootHealth()
			e.wantNoRestart2(id)
		})
	}
}

// A health restart's own stop doesn't hold the VM, but an explicit stop that
// joins it does.
func TestHealth_StopJoiningRestartHolds(t *testing.T) {
	ctx := context.Background()
	for _, async := range []bool{false, true} {
		t.Run(fmt.Sprintf("async=%v", async), func(t *testing.T) {
			e := newHealthEnv(t)
			id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), RestartPolicy: domain.RestartPolicyAlways})
			e.beginRestart(id)
			before := e.get(id)
			if before.StopHold {
				t.Fatal("health restart holds the vm")
			}
			done := make(chan error, 1)
			go func() { done <- e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Async: async}) }()
			eventually(t, "hold to be stored", func() bool { return e.get(id).StopHold })
			if vm := e.get(id); !vm.Draining() || !vm.DrainDeadline.Equal(*before.DrainDeadline) {
				t.Fatalf("joining moved the deadline: %+v", vm)
			}
			e.rt.exit(id)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			e.waitStopped(id)
			eventually(t, "stop to finish", func() bool { return !e.svc.Stopping(id) })
			e.wantCounts(1, 0)
			e.wantNoRestart2(id)
			e.stop()
			e.svc.Shutdown(ctx)
			e.bootHealth()
			e.wantNoRestart2(id)
			if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.StopHold {
				t.Fatalf("vm = %+v, want it held stopped", vm)
			}
		})
	}
}

// wantNoRestart2 is wantNoRestart for VMs that may be gone.
func (e *healthEnv) wantNoRestart2(id string) {
	e.t.Helper()
	before := e.starts(id)
	e.clock.advance(time.Hour)
	time.Sleep(5 * time.Millisecond)
	e.wantStarts(id, before)
}

func TestHealth_NotWhileHeldDrainingOrStopped(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.slowStop()
	e.checks(healthy, broken, broken)
	e.drain(id, 3600)
	for range 30 {
		e.clock.advance(10 * time.Second)
		eventually(t, "idle", e.svc.HealthIdle)
	}
	if vm := e.get(id); !vm.Draining() || vm.Health.Restarts != 0 {
		t.Fatalf("vm = %+v", vm)
	}
	e.wantCounts(1, 0)
	e.rt.exit(id)
	e.waitStopped(id)
	e.wantNoRestart2(id)
}

// A check that fails because the VM is being stopped meanwhile is ignored.
func TestHealth_StopDuringCheck(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.checks(healthy, broken, broken)
	gate := make(chan struct{})
	e.hr.set(func() { e.hr.gate, e.hr.next = gate, broken })
	e.clock.advance(10 * time.Second)
	eventually(t, "check to begin", func() bool { e.hr.pmu.Lock(); defer e.hr.pmu.Unlock(); return e.hr.running == 1 })
	if err := e.svc.StopVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	close(gate)
	eventually(t, "idle", e.svc.HealthIdle)
	e.wantNoRestart2(id)
	if vm := e.get(id); vm.State != domain.VMStateStopped || vm.Health.Restarts != 0 {
		t.Fatalf("vm = %+v", vm)
	}
}

// The exit of the main process is for restart_policy alone, even if a check
// fails before the exit was noticed.
func TestHealth_ExitIsLeftToRestartPolicy(t *testing.T) {
	e := newHealthEnv(t)
	once := e.runChecked(testCheck())
	e.checks(healthy, broken, broken)
	e.rt.exit(once) // no event yet
	e.hr.set(func() { e.hr.next = broken })
	for range 5 {
		e.clock.advance(10 * time.Second)
		eventually(t, "idle", e.svc.HealthIdle)
	}
	if vm := e.get(once); vm.Health.Restarts != 0 {
		t.Fatalf("vm = %+v", vm)
	}
	e.deliver(once)
	eventually(t, "exit to be handled", e.svc.ExitsHandled)
	e.wantNoRestart(once)
}

// Crash restarts begin a new start period but keep the health restart count.
func TestHealth_CrashRestartRearms(t *testing.T) {
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed})
	e.checks(healthy)
	e.checks(times(3, broken)...)
	e.wantStarts(id, 2)
	e.crash(id)
	e.wantRestartAfter(id, 5*time.Second)
	if vm := e.get(id); vm.Health.Restarts != 1 || vm.HealthState() != domain.HealthStateStarting {
		t.Fatalf("health = %+v", vm.Health)
	}
	e.checks(times(29, broken)...)
	e.wantStarts(id, 3)
	e.checks(broken)
	e.wantStarts(id, 4)
}

func TestHealth_FailedStartIsRetried(t *testing.T) {
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), RestartStrategy: domain.RestartStrategyFixed})
	e.checks(healthy, broken, broken)
	e.cr.onStart(func(context.Context, string) error { return errors.New("boom") })
	e.checks(broken)
	eventually(t, "retry", func() bool { return e.clock.next() == 5*time.Second })
	if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.Health.Restarting {
		t.Fatalf("vm = %+v", vm)
	}
	e.cr.onStart(nil)
	e.wantRestartAfter(id, 5*time.Second)
	if vm := e.get(id); vm.Health.Restarting || vm.Health.Restarts != 1 {
		t.Fatalf("vm = %+v", vm)
	}
}

// A health restart that the daemon's own restart interrupts is finished by the
// next process, also without a restart policy.
func TestHealth_RestartSurvivesDaemonRestart(t *testing.T) {
	for _, exited := range []bool{false, true} {
		name := "still draining"
		if exited {
			name = "exited meanwhile"
		}
		t.Run(name, func(t *testing.T) {
			e := newHealthEnv(t)
			id := e.runChecked(testCheck())
			e.beginRestart(id)
			e.stop()
			e.svc.Shutdown(context.Background())
			if exited {
				e.rt.exit(id)
			}
			e.bootHealth()
			if !exited {
				e.wantStarts(id, 1)
				e.rt.exit(id)
			}
			eventually(t, "restart to be carried on", func() bool { return !e.get(id).Draining() && !e.svc.Stopping(id) })
			time.Sleep(5 * time.Millisecond)
			e.clock.advance(time.Second) // the delay of a resumed restart
			eventually(t, "restart", func() bool { return e.starts(id) == 2 && e.get(id).State == domain.VMStateRunning })
			eventually(t, "status", func() bool { return !e.get(id).Health.Restarting })
			if s, _ := e.rt.counts(); s != 1 {
				t.Fatalf("signals = %d", s)
			}
		})
	}
}

func TestHealth_StopFailure(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.checks(healthy, broken, broken)
	e.rt.signalFn = func() error { return errors.New("no signal") }
	e.checks(broken)
	eventually(t, "failure to be recorded", func() bool { return !e.get(id).Health.Restarting })
	vm := e.get(id)
	if vm.State != domain.VMStateRunning || vm.DrainDeadline != nil || vm.Health.Restarts != 1 {
		t.Fatalf("vm = %+v", vm)
	}
	e.checks(healthy) // still checked
	e.wantStarts(id, 1)
}

func TestHealth_UpdateCheck(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	id := e.runChecked(nil)
	vm, err := e.svc.UpdateHealthCheck(ctx, id, testCheck())
	if err != nil || vm.HealthCheck == nil {
		t.Fatalf("update = %+v, %v", vm, err)
	}
	e.checks(healthy, broken, broken)
	if _, err := e.svc.UpdateHealthCheck(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	e.hr.set(func() { e.hr.next = broken })
	e.clock.advance(time.Hour)
	e.wantStarts(id, 1)
	if vm := e.get(id); vm.HealthCheck != nil || vm.Health != (domain.HealthStatus{}) {
		t.Fatalf("vm = %+v", vm)
	}
	if _, err := e.svc.UpdateHealthCheck(ctx, id, &domain.HealthCheck{}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("empty check = %v", err)
	}
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", HealthCheck: &domain.HealthCheck{}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("create with empty check = %v", err)
	}
}

func TestHealth_HTTP(t *testing.T) {
	var mu sync.Mutex
	var h http.HandlerFunc
	var proxied, redirected bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		f := h
		redirected = redirected || r.URL.Path == "/elsewhere"
		mu.Unlock()
		f(w, r)
	}))
	defer srv.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { mu.Lock(); proxied = true; mu.Unlock() }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	check := &domain.HTTPHealthCheck{Port: port, Path: "/livez?x=1"}
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/livez?x=1" {
				code = http.StatusTeapot
			}
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(code)
		}
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{"200", status(200), "healthy"},
		{"204", status(204), "healthy"},
		{"503", status(503), "failed: HTTP status 503"},
		{"redirect is not followed", status(302), "failed: HTTP status 302"},
		{"closed", func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		}, "failed: no valid HTTP answer"},
	} {
		mu.Lock()
		h = tc.h
		mu.Unlock()
		if got := app.ProbeHTTP(context.Background(), "127.0.0.1", check); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if proxied || redirected {
		t.Errorf("proxied = %v, redirected = %v", proxied, redirected)
	}
	if got := app.ProbeHTTP(context.Background(), "", check); got != "error: the vm has no address" {
		t.Errorf("no address: %s", got)
	}
	srv.Close()
	if got := app.ProbeHTTP(context.Background(), "127.0.0.1", check); got != "failed: connection refused" {
		t.Errorf("refused: %s", got)
	}
	for errno, want := range map[syscall.Errno]string{
		syscall.EHOSTUNREACH: "timed out: no route to host",
		syscall.ENETUNREACH:  "error: connect to the vm: network is unreachable",
		syscall.EMFILE:       "error: connect to the vm: too many open files",
		syscall.ECONNRESET:   "failed: connection reset by peer",
	} {
		if got := app.ClassifyHTTPError(&url.Error{Op: "Get", Err: &net.OpError{Op: "dial", Err: errno}}); got != want {
			t.Errorf("%v: %s, want %s", errno, got, want)
		}
	}
}

// The HTTP form goes to the address the VM has now.
func TestHealth_HTTPUsesCurrentAddress(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { mu.Lock(); hits++; mu.Unlock() }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := newHealthEnv(t)
	c := testCheck()
	c.Command, c.HTTP = nil, &domain.HTTPHealthCheck{Port: port}
	id := e.runChecked(c)
	if err := e.store.UpdateNetwork(ctx, id, "127.0.0.1", "", ""); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(10 * time.Second)
	eventually(t, "healthy", func() bool { return e.get(id).HealthState() == domain.HealthStateHealthy })
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("hits = %d", hits)
	}
}

func TestCrashRestart_LimitedTries(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed, RestartMaxTries: 2})
	for range 2 {
		e.crash(id)
		e.wantRestartAfter(id, 5*time.Second)
	}
	// Up long enough: counts from the beginning.
	e.clock.advance(10 * time.Minute)
	e.crash(id)
	e.wantRestartAfter(id, 5*time.Second)
	if vm := e.get(id); vm.RestartTries != 1 {
		t.Fatalf("tries = %d", vm.RestartTries)
	}
	e.eventTypes()

	// A failed start is a try, too.
	e.cr.onStart(func(context.Context, string) error { return errors.New("boom") })
	e.crash(id)
	e.clock.advance(5 * time.Second)
	eventually(t, "to give up", func() bool { return e.get(id).RestartGaveUp })
	e.cr.onStart(nil)
	e.wantNoRestart(id)
	if vm := e.get(id); vm.State != domain.VMStateStopped || vm.RestartTries != 2 {
		t.Fatalf("vm = %+v", vm)
	}
	if got, want := e.eventTypes(), []string{"exited", "gave_up:exits"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}

	// Not started by the next daemon process either, only explicitly.
	e.stop()
	e.svc.Shutdown(ctx)
	e.bootHealth()
	e.wantNoRestart(id)
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if vm := e.get(id); vm.RestartGaveUp || vm.RestartTries != 0 {
		t.Fatalf("vm = %+v", vm)
	}
	e.crash(id)
	e.wantRestartAfter(id, 5*time.Second)

	if _, err := e.svc.UpdateRestartPolicyWithLimit(ctx, id, domain.RestartPolicyAlways, domain.RestartStrategyFixed, new(-1)); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("negative limit = %v", err)
	}
	if vm, err := e.svc.UpdateRestartPolicyWithLimit(ctx, id, domain.RestartPolicyAlways, domain.RestartStrategyFixed, new(0)); err != nil || vm.RestartMaxTries != 0 {
		t.Fatalf("update = %+v, %v", vm, err)
	}
	for range 5 {
		e.crash(id)
		e.wantRestartAfter(id, 5*time.Second)
	}
}

func TestHealth_ExportImport(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "src", HealthCheck: testCheck(), RestartMaxTries: 4})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(ctx, vm.ID, false, &buf); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(ctx, &buf, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.VM.HealthCheck, testCheck()) || res.VM.RestartMaxTries != 4 {
		t.Fatalf("imported = %+v", res.VM)
	}
	m := app.ExportManifest{Version: 1, VM: app.ManifestVM{Name: "a", Image: "b", HealthCheck: &domain.HealthCheck{}}}
	if err := m.Validate(); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("manifest with a bad check = %v", err)
	}
}
