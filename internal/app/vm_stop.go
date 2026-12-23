// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// stopRecordTimeout bounds the store and runtime calls that record how a
	// stop ended, which run after its caller may have gone.
	stopRecordTimeout = 30 * time.Second
	// stopAbandonTimeout bounds how long Shutdown waits for stops it has
	// abandoned to return.
	stopAbandonTimeout = 5 * time.Second
)

// StopVMOptions are per-request stop settings.
type StopVMOptions struct {
	// GraceSec overrides the VM's stop_grace_sec; nil uses the VM's setting.
	GraceSec *int
	// Async returns once the stop signal was sent and finishes the stop in
	// the background (a drain).
	Async bool
	// Force skips the grace period: the VM is killed at once, without its
	// stop signal. Joining a stop in progress cuts its grace period short.
	// It can't be combined with GraceSec.
	Force bool
}

// stopClock is the time source for stop deadlines.
type stopClock struct {
	now func() time.Time
	// after runs f once d has passed, unless the returned function is called first.
	after func(d time.Duration, f func()) (cancel func())
}

func realStopClock() stopClock {
	return stopClock{
		now: func() time.Time { return time.Now().UTC() },
		after: func(d time.Duration, f func()) func() {
			t := time.AfterFunc(d, f)
			return func() { t.Stop() }
		},
	}
}

// vmStop is one stop in progress. It runs on the daemon's own context, so a
// client that disconnects does not cut the grace period short. Fields other
// than the channels are guarded by VMService.stopsMu; err is set before done
// is closed.
type vmStop struct {
	deadline time.Time
	hold     bool // hold to keep once the signal was sent
	prevHold bool // hold to go back to when the signal could not be sent
	// finishing is set once the task is gone: the stop can't be joined any
	// more, because the VM may be started again before it leaves the map.
	finishing   bool
	killed      bool
	cancelTimer func()
	kill        chan struct{} // closed at the deadline
	signaled    chan struct{} // closed once the stop signal was sent
	done        chan struct{}
	err         error
}

// vmLock serializes deciding to start or stop one VM.
type vmLock struct {
	ch   chan struct{}
	refs int
}

// lockVM waits for the start/stop lock of VM id. Call the returned function to
// release it. The lock is not held while a stop waits out its grace period.
func (s *VMService) lockVM(ctx context.Context, id string) (func(), error) {
	s.vmLocksMu.Lock()
	l := s.vmLocks[id]
	if l == nil {
		l = &vmLock{ch: make(chan struct{}, 1)}
		s.vmLocks[id] = l
	}
	l.refs++
	s.vmLocksMu.Unlock()

	unref := func() {
		s.vmLocksMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(s.vmLocks, id)
		}
		s.vmLocksMu.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		return func() { <-l.ch; unref() }, nil
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
}

// StopVM stops a running VM and waits for it. The VM then stays stopped,
// whatever its restart policy, until it is started explicitly. It is
// idempotent: stopping an already-stopped VM holds it stopped and returns nil.
func (s *VMService) StopVM(ctx context.Context, ref string) error {
	return s.StopVMWithOptions(ctx, ref, StopVMOptions{})
}

// StopVMWithOptions is StopVM with per-request settings. Stopping a VM that is
// already being stopped joins that stop: no second signal is sent, and an
// explicit grace period may bring its deadline forward but not push it back.
func (s *VMService) StopVMWithOptions(ctx context.Context, ref string, opts StopVMOptions) error {
	if opts.GraceSec != nil && (*opts.GraceSec < 1 || *opts.GraceSec > domain.MaxStopGraceSec) {
		return fmt.Errorf("grace_sec must be between 1 and %d: %w", domain.MaxStopGraceSec, domain.ErrValidation)
	}
	if opts.Force && opts.GraceSec != nil {
		return fmt.Errorf("force and grace_sec can't be combined: %w", domain.ErrValidation)
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return err
	}
	var st *vmStop
	for {
		var retry bool
		st, retry, err = s.beginStop(ctx, vm.ID, opts)
		if err != nil {
			return err
		}
		if st == nil {
			return nil // already stopped, idempotent
		}
		if !retry {
			break
		}
		select {
		case <-st.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	var signaled <-chan struct{} // nil never fires: a synchronous stop waits for done
	if opts.Async {
		signaled = st.signaled
	}
	select {
	case <-signaled:
		return nil
	case <-st.done:
		return st.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// beginStop starts stopping VM id, or joins the stop in progress. It returns
// nil when the VM is already stopped. In each case it holds the VM stopped until
// it is started explicitly, and cancels a pending restart. With retry set, the returned stop is finishing: wait for it and begin
// again.
func (s *VMService) beginStop(ctx context.Context, id string, opts StopVMOptions) (st *vmStop, retry bool, err error) {
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, false, err
	}
	s.cancelRestart(id)
	// A start whose task couldn't be stopped holds the VM's memory although
	// the store doesn't have it running; try again now, and free the memory
	// once the task is really gone.
	if vm.State != domain.VMStateRunning && s.holdsMemory(id) {
		if err := s.runtime.Stop(ctx, id); err != nil {
			log.Warn("stop: unrecorded task still can't be stopped, keeping its memory held", "id", id, "err", err)
			return nil, false, fmt.Errorf("stop unrecorded task: %w", err)
		}
		s.dropHold(id)
		if vm.State == domain.VMStateCreated {
			return nil, false, nil
		}
	}
	if vm.State == domain.VMStateStopped {
		// An explicit stop wipes secret files kept for a restart, also of a
		// VM that isn't running.
		s.secretsAfterExit(ctx, vm, true)
		if !vm.StopHold {
			// Keeps it stopped across daemon restarts, whatever its policy.
			if err := s.store.SetDrain(ctx, id, nil, true); err != nil {
				return nil, false, fmt.Errorf("store stop hold: %w", err)
			}
		}
		return nil, false, nil
	}
	if vm.State != domain.VMStateRunning {
		return nil, false, errNotRunning(vm, "be stopped")
	}

	grace := vm.StopGrace()
	if opts.GraceSec != nil {
		grace = time.Duration(*opts.GraceSec) * time.Second
	}
	deadline := s.clock.now().Add(grace)
	if opts.Force {
		deadline = s.clock.now()
	}

	s.stopsMu.Lock()
	closed, cur := s.stopsClosed, s.stops[id]
	var curDeadline time.Time
	var curHold, finishing bool
	if cur != nil {
		curDeadline, curHold, finishing = cur.deadline, cur.hold, cur.finishing
	}
	s.stopsMu.Unlock()
	if closed {
		return nil, false, errStopsClosed
	}
	if finishing {
		return cur, true, nil
	}

	if cur != nil {
		// Only an explicit grace period moves the deadline, so a plain retry
		// can't cut short the time another caller granted.
		if (opts.GraceSec == nil && !opts.Force) || deadline.After(curDeadline) {
			deadline = curDeadline
		}
		// The stop may be a health restart's, which doesn't hold the VM.
		if !curHold || !deadline.Equal(curDeadline) {
			if err := s.store.SetDrain(ctx, id, &deadline, true); err != nil {
				return nil, false, fmt.Errorf("store drain: %w", err)
			}
			s.stopsMu.Lock()
			cur.hold = true
			s.stopsMu.Unlock()
			s.limitStop(cur, deadline)
		}
		if opts.Force {
			s.killStop(cur)
		}
		return cur, false, nil
	}

	st, err = s.startStop(ctx, vm, deadline, true, opts.Force)
	return st, false, err
}

// startStop begins to stop vm, which is running and not being stopped. The
// caller holds the VM's lock. With force set, the VM is killed at once.
func (s *VMService) startStop(ctx context.Context, vm *domain.VM, deadline time.Time, hold, force bool) (*vmStop, error) {
	// Stored before the signal is sent, so a daemon that dies in between
	// still finishes the stop.
	if err := s.store.SetDrain(ctx, vm.ID, &deadline, hold); err != nil {
		return nil, fmt.Errorf("store drain: %w", err)
	}
	st := s.runStop(vm, deadline, hold, false, force)
	if st == nil {
		if err := s.store.SetDrain(context.WithoutCancel(ctx), vm.ID, nil, vm.StopHold); err != nil {
			log.Warn("stop: clear drain", "id", vm.ID, "err", err)
		}
		return nil, errStopsClosed
	}
	return st, nil
}

var errStopsClosed = fmt.Errorf("daemon is shutting down: %w", domain.ErrUnavailable)

// runStop registers a stop of vm and runs it in the background. With resume
// set, the stop signal was sent by an earlier daemon process and is not
// repeated. With force set, no stop signal is sent and the VM is killed at
// once. It returns nil when the daemon is shutting down.
func (s *VMService) runStop(vm *domain.VM, deadline time.Time, hold, resume, force bool) *vmStop {
	st := &vmStop{
		deadline: deadline,
		hold:     hold,
		prevHold: vm.StopHold,
		kill:     make(chan struct{}),
		signaled: make(chan struct{}),
		done:     make(chan struct{}),
	}
	skipSignal := resume || force
	if skipSignal {
		close(st.signaled)
	}
	s.stopsMu.Lock()
	if s.stopsClosed {
		s.stopsMu.Unlock()
		return nil
	}
	s.stops[vm.ID] = st
	s.armStopLocked(st)
	if force {
		st.killed = true
		close(st.kill)
	}
	s.stopsMu.Unlock()
	unmark := s.markStopping(vm.ID)

	go func() {
		ctl := domain.StopControl{Kill: st.kill, SkipSignal: skipSignal}
		if !skipSignal {
			ctl.Signaled = func() { close(st.signaled) }
		}
		err := s.runtime.Stop(s.stopsCtx, vm.ID, domain.WithStopControl(ctl))
		if err == nil {
			s.dropHold(vm.ID)
		}

		s.stopsMu.Lock()
		st.finishing = true
		st.cancelTimer()
		hold := st.hold
		s.stopsMu.Unlock()

		st.err = s.recordStop(vm, st, hold, err)

		s.stopsMu.Lock()
		delete(s.stops, vm.ID)
		s.stopsMu.Unlock()
		unmark()
		close(st.done)
	}()
	return st
}

// recordStop stores the outcome of a stop whose runtime call returned stopErr.
func (s *VMService) recordStop(vm *domain.VM, st *vmStop, hold bool, stopErr error) error {
	signaled := false
	select {
	case <-st.signaled:
		signaled = true
	default:
	}
	if stopErr != nil && s.stopsCtx.Err() != nil && signaled {
		// Shutdown left the VM to finish on its own. The stored deadline makes
		// the next daemon process carry on from here.
		log.Info("stop left to the next daemon start", "id", vm.ID, "name", vm.Name, "deadline", st.deadline)
		return errStopsClosed
	}

	ctx, cancel := context.WithTimeout(context.Background(), stopRecordTimeout)
	defer cancel()
	if stopErr != nil {
		running, err := s.runtime.TaskRunning(ctx, vm.ID)
		if err != nil || running {
			// A VM that got the signal but could not be taken down is still
			// meant to stop, so it keeps its hold.
			if !signaled {
				hold = st.prevHold
			}
			if err := s.store.SetDrain(ctx, vm.ID, nil, hold); err != nil {
				log.Error("stop: clear drain", "id", vm.ID, "err", err)
			}
			log.Error("vm stop failed", "id", vm.ID, "name", vm.Name, "err", stopErr)
			return fmt.Errorf("runtime stop: %w", stopErr)
		}
		log.Warn("vm stopped, but its task was not cleaned up", "id", vm.ID, "err", stopErr)
	}

	// A stopped VM holds no remote device: its leases end with it.
	s.releaseRemoteDevices(ctx, vm.ID)
	// Nor secret files: an explicit stop wipes them.
	s.secretsAfterExit(ctx, vm, hold)
	now := time.Now().UTC()
	if err := s.store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", now); err != nil {
		log.Error("stop: record exit", "id", vm.ID, "err", err)
		return fmt.Errorf("store update: %w", err)
	}
	// Read it back: settings may have changed during a long grace period, and
	// a VM deleted meanwhile must not be announced to the cluster again.
	switch cur, err := s.store.Get(ctx, vm.ID); {
	case err == nil:
		s.syncVM(ctx, cur)
		s.emitLifecycleEvent(ctx, WebhookVMStopped, cur)
	case !errors.Is(err, domain.ErrNotFound):
		log.Warn("stop: reload vm", "id", vm.ID, "err", err)
	}
	log.Info("vm stopped", "id", vm.ID, "name", vm.Name, "held", hold)
	return nil
}

// armStopLocked (re)starts st's deadline timer. The caller holds stopsMu.
func (s *VMService) armStopLocked(st *vmStop) {
	if st.cancelTimer != nil {
		st.cancelTimer()
	}
	st.cancelTimer = s.clock.after(st.deadline.Sub(s.clock.now()), func() {
		s.stopsMu.Lock()
		defer s.stopsMu.Unlock()
		if !st.killed && !st.finishing {
			st.killed = true
			close(st.kill)
		}
	})
}

// limitStop brings st's deadline forward to at most deadline.
func (s *VMService) limitStop(st *vmStop, deadline time.Time) {
	s.stopsMu.Lock()
	defer s.stopsMu.Unlock()
	if st.finishing || !deadline.Before(st.deadline) {
		return
	}
	st.deadline = deadline
	s.armStopLocked(st)
}

// killStop ends st's grace period at once: the VM is killed now.
func (s *VMService) killStop(st *vmStop) {
	s.stopsMu.Lock()
	defer s.stopsMu.Unlock()
	if !st.killed && !st.finishing {
		st.killed = true
		close(st.kill)
	}
}

// activeStop returns the stop in progress for VM id, or nil.
func (s *VMService) activeStop(id string) *vmStop {
	s.stopsMu.Lock()
	defer s.stopsMu.Unlock()
	return s.stops[id]
}

// overrideStop ends a stop in progress for VM id so the VM can be deleted. The
// VM gets no more than the default grace period from now.
func (s *VMService) overrideStop(ctx context.Context, id string) error {
	st := s.activeStop(id)
	if st == nil {
		return nil
	}
	s.limitStop(st, s.clock.now().Add(domain.DefaultStopGrace))
	select {
	case <-st.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// closeStops refuses new stops and returns the ones in progress.
func (s *VMService) closeStops() map[string]*vmStop {
	s.stopsMu.Lock()
	defer s.stopsMu.Unlock()
	s.stopsClosed = true
	out := make(map[string]*vmStop, len(s.stops))
	for id, st := range s.stops {
		out[id] = st
	}
	return out
}

// abandonStops makes the given stops return without killing their VMs, and
// waits for them to do so.
func (s *VMService) abandonStops(stops map[string]*vmStop) {
	s.stopsCancel()
	timeout := time.After(stopAbandonTimeout)
	for id, st := range stops {
		select {
		case <-st.done:
		case <-timeout:
			log.Warn("shutdown: stop still in progress", "id", id)
			return
		}
	}
}

// UpdateStopGrace sets how long the VM has to exit after its stop signal, in
// seconds; 0 restores the default. A stop in progress keeps its deadline.
func (s *VMService) UpdateStopGrace(ctx context.Context, ref string, graceSec int) (*domain.VM, error) {
	if err := domain.ValidateStopGraceSec(graceSec); err != nil {
		return nil, err
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if err := s.store.UpdateStopGrace(ctx, vm.ID, graceSec); err != nil {
		return nil, fmt.Errorf("store update stop grace: %w", err)
	}
	vm.StopGraceSec = graceSec
	log.Info("stop grace updated", "id", vm.ID, "stop_grace_sec", graceSec)
	return s.visible(ctx, vm), nil
}

// UpdateRunsAs sets the identity that runs in the VM, which may then not stop,
// change or delete it; empty clears it. It takes effect at once, also on a
// running VM. The identity named in runs_as can't change or clear it.
func (s *VMService) UpdateRunsAs(ctx context.Context, ref, runsAs string) (*domain.VM, error) {
	if err := domain.ValidateRunsAs(runsAs); err != nil {
		return nil, err
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if err := s.store.UpdateRunsAs(ctx, vm.ID, runsAs); err != nil {
		return nil, fmt.Errorf("store update runs_as: %w", err)
	}
	vm.RunsAs = runsAs
	log.Info("runs_as updated", "id", vm.ID, "runs_as", runsAs)
	return s.visible(ctx, vm), nil
}
