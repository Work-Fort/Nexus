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
