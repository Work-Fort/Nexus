// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// observeCheck is testCheck that never restarts the VM.
func observeCheck() *domain.HealthCheck {
	c := testCheck()
	c.MaxRestarts, c.ObserveOnly = 0, true
	return c
}

// wantObservedOnly fails unless VM id is running with its first start and no
// health restart recorded.
func (e *healthEnv) wantObservedOnly(id string, state domain.HealthState) {
	e.t.Helper()
	e.wantStarts(id, 1)
	vm := e.get(id)
	if vm.State != domain.VMStateRunning || vm.HealthState() != state || vm.Health.Restarts != 0 ||
		vm.Health.GaveUp || vm.Health.Restarting || vm.DrainDeadline != nil {
		e.t.Fatalf("vm = %+v, health %+v, want state %q", vm, vm.Health, state)
	}
	if s, _ := e.rt.counts(); s != 0 {
		e.t.Fatalf("stop signals = %d", s)
	}
	if c := e.svc.VMRestartCounts(id); c.Health != 0 {
		e.t.Fatalf("counts = %+v", c)
	}
}

func TestHealth_ObserveOnlyFailuresNeverRestart(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(observeCheck())
	if c := e.get(id).HealthCheck; c.MaxRestarts != 0 || !c.ObserveOnly {
		t.Fatalf("check = %+v", c)
	}
	e.checks(healthy)
	e.checks(times(3, broken)...)
	e.wantObservedOnly(id, domain.HealthStateUnhealthy)
	// Sustained failures, far past the backoff and any limit.
	e.checks(times(400, broken)...)
	e.wantObservedOnly(id, domain.HealthStateUnhealthy)
	e.checks(healthy)
	e.wantObservedOnly(id, domain.HealthStateHealthy)
	e.checks(noExec)
	e.wantObservedOnly(id, domain.HealthStateError)
	if got, want := e.eventTypes(), []string{"healthy", "unhealthy", "healthy", "health_error"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func TestHealth_ObserveOnlyTimeoutsNeverRestart(t *testing.T) {
	e := newHealthEnv(t)
	id := e.runChecked(observeCheck())
	e.checks(healthy)
	e.checks(times(20, silent)...) // well past timeout_threshold_sec
	e.wantObservedOnly(id, domain.HealthStateUnhealthy)
	if got, want := e.eventTypes(), []string{"healthy", "unhealthy"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// An HTTP check needs no command run in the VM, and observes the same way.
func TestHealth_ObserveOnlyHTTP(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	hits, code := 0, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		c := code
		mu.Unlock()
		w.WriteHeader(c)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := newHealthEnv(t)
	c := observeCheck()
	c.Command, c.HTTP = nil, &domain.HTTPHealthCheck{Port: port, Path: "/"}
	id := e.runChecked(c)
	if err := e.store.UpdateNetwork(ctx, id, "127.0.0.1", "", ""); err != nil {
		t.Fatal(err)
	}
	step := func() {
		t.Helper()
		mu.Lock()
		n := hits
		mu.Unlock()
		e.clock.advance(10 * time.Second)
		eventually(t, "http check", func() bool { mu.Lock(); defer mu.Unlock(); return hits > n })
		eventually(t, "result to be handled", e.svc.HealthIdle)
	}
	step()
	mu.Lock()
	code = http.StatusServiceUnavailable
	mu.Unlock()
	for range 50 {
		step()
	}
	e.wantObservedOnly(id, domain.HealthStateUnhealthy)
	if e.hr.probes != 0 {
		t.Fatalf("commands run in the vm = %d", e.hr.probes)
	}
	if got, want := e.eventTypes(), []string{"healthy", "unhealthy"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// A new daemon process never restarts an observe-only VM for its health, not
// even when the store says a health restart was under way.
func TestHealth_ObserveOnlySurvivesDaemonRestart(t *testing.T) {
	ctx := context.Background()
	stale := domain.HealthStatus{State: domain.HealthStateUnhealthy, Restarts: 1, Restarting: true, LastFailure: "exit code 1"}

	t.Run("running", func(t *testing.T) {
		e := newHealthEnv(t)
		id := e.runChecked(observeCheck())
		e.checks(healthy)
		e.checks(times(3, broken)...)
		e.stop()
		e.svc.Shutdown(ctx)
		if err := e.store.SetHealthStatus(ctx, id, stale); err != nil {
			t.Fatal(err)
		}
		e.bootHealth()
		eventually(t, "stale restart to be dropped", func() bool { return !e.get(id).Health.Restarting })
		e.checks(times(100, broken)...)
		e.wantStarts(id, 1)
		if vm := e.get(id); vm.State != domain.VMStateRunning || vm.Health.Restarts > 1 || vm.Health.GaveUp {
			t.Fatalf("vm = %+v", vm)
		}
	})

	t.Run("exited meanwhile", func(t *testing.T) {
		e := newHealthEnv(t)
		id := e.runChecked(observeCheck())
		e.stop()
		e.svc.Shutdown(ctx)
		e.rt.exit(id)
		if err := e.store.SetHealthStatus(ctx, id, stale); err != nil {
			t.Fatal(err)
		}
		e.bootHealth()
		e.clock.advance(time.Hour)
		eventually(t, "stale restart to be dropped", func() bool { return !e.get(id).Health.Restarting })
		time.Sleep(5 * time.Millisecond)
		e.clock.advance(time.Hour)
		e.wantStarts(id, 1)
		if vm := e.get(id); vm.State == domain.VMStateRunning {
			t.Fatalf("vm without a restart policy started again: %+v", vm)
		}
	})

	// A health restart begun under an earlier check stops the VM, but the
	// new process never starts it again once the check observes only.
	t.Run("draining", func(t *testing.T) {
		e := newHealthEnv(t)
		id := e.runChecked(testCheck())
		e.beginRestart(id)
		e.stop()
		e.svc.Shutdown(ctx)
		if err := e.store.UpdateHealthCheck(ctx, id, observeCheck()); err != nil {
			t.Fatal(err)
		}
		e.bootHealth()
		e.rt.exit(id)
		eventually(t, "stop to finish", func() bool { return !e.get(id).Draining() && !e.svc.Stopping(id) })
		eventually(t, "stale restart to be dropped", func() bool { return !e.get(id).Health.Restarting })
		time.Sleep(5 * time.Millisecond)
		e.clock.advance(time.Hour)
		e.wantStarts(id, 1)
	})
}

// Switching to an observe-only check while a health restart is under way is
// refused until the VM runs again, so the restart can't outlive the switch.
func TestHealth_ObserveOnlyFencesPendingRestart(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	id := e.runChecked(testCheck())
	e.beginRestart(id)
	if _, err := e.svc.UpdateHealthCheck(ctx, id, observeCheck()); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("switch during restart = %v", err)
	}
	if c := e.get(id).HealthCheck; c.ObserveOnly {
		t.Fatalf("check changed: %+v", c)
	}
	e.rt.exit(id)
	eventually(t, "restart", func() bool {
		vm := e.get(id)
		return e.starts(id) == 2 && vm.State == domain.VMStateRunning && !vm.Health.Restarting
	})
	vm, err := e.svc.UpdateHealthCheck(ctx, id, observeCheck())
	if err != nil || !vm.HealthCheck.ObserveOnly || vm.Health.Restarts != 0 {
		t.Fatalf("switch once running = %+v, %v", vm, err)
	}
	e.rt.signalFn = func() error { e.rt.exit(id); return nil }
	e.checks(healthy)
	e.checks(times(100, broken)...)
	e.wantStarts(id, 2)
	if vm := e.get(id); vm.HealthState() != domain.HealthStateUnhealthy || vm.Health.Restarts != 0 || vm.Health.GaveUp {
		t.Fatalf("vm = %+v", vm.Health)
	}
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", HealthCheck: &domain.HealthCheck{
		Command: []string{"check"}, ObserveOnly: true, MaxRestarts: 2,
	}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("observe_only with max_restarts = %v", err)
	}
}
