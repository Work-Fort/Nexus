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
	backoffInitial    = 1 * time.Second
	backoffMax        = 60 * time.Second
	backoffReset      = 30 * time.Second
	fixedRestartDelay = 5 * time.Second
	// immediateRetryDelay spaces the retries of a failed restart whose
	// strategy has no delay of its own.
	immediateRetryDelay = 1 * time.Second
	// restartTimeout bounds one restart attempt, which holds the VM's
	// start/stop lock.
	restartTimeout = 5 * time.Minute
)

// vmExit is one exit event of a VM's main process.
type vmExit struct {
	code uint32
	at   time.Time
}

// backoffState tracks per-VM restart backoff.
type backoffState struct {
	startedAt time.Time     // last successful start; zero until there is one
	delay     time.Duration // delay of the next restart
}

// pendingRestart is a restart waiting out its delay. Its fields are not
// changed once it is scheduled.
type pendingRestart struct {
	strategy domain.RestartStrategy
	exitCode uint32
	// recorded is set when the store has the VM as stopped, so any other
	// state means that something else changed it.
	recorded bool
	cancel   func()
}

// StartCrashMonitor runs the crash monitoring loop in a goroutine. It
// subscribes to containerd task exit events and restarts VMs with
// restart_policy=always using their configured strategy. Cancelling ctx stops
// it and drops the restarts that have not begun; Shutdown waits for the others.
func (s *VMService) StartCrashMonitor(ctx context.Context) {
	go func() {
		err := s.runtime.WatchExits(ctx, func(id string, exitCode uint32) {
			// A stop or delete through the API owns this exit, however that ends.
			if s.isStopping(id) {
				log.Debug("crash monitor: ignoring exit of vm stopped through the api", "id", id)
				return
			}
			s.queueExit(ctx, id, vmExit{code: exitCode, at: s.clock.now()})
		})
		if err != nil && ctx.Err() == nil {
			log.Error("crash monitor stopped", "err", err)
		}
	}()
}

// queueExit handles ev after the earlier exits of the same VM, without making
// the exits of other VMs wait.
func (s *VMService) queueExit(ctx context.Context, id string, ev vmExit) {
	s.exitsMu.Lock()
	defer s.exitsMu.Unlock()
	queue, busy := s.exits[id]
	s.exits[id] = append(queue, ev)
	if !busy {
		go s.drainExits(ctx, id)
	}
}

func (s *VMService) drainExits(ctx context.Context, id string) {
	for {
		s.exitsMu.Lock()
		queue := s.exits[id]
		if len(queue) == 0 {
			delete(s.exits, id)
			s.exitsMu.Unlock()
			return
		}
		ev := queue[0]
		s.exits[id] = queue[1:]
		s.exitsMu.Unlock()
		s.handleExit(ctx, id, ev)
	}
}

// handleExit records an exit that the API did not ask for, and schedules the
// restart the VM's policy calls for.
func (s *VMService) handleExit(ctx context.Context, id string, ev vmExit) {
	// A start holds the lock until it is recorded, so the exit of a VM that
	// dies right after it started is not mistaken for a late one.
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		log.Debug("crash monitor: vm not found", "container_id", id, "err", err)
		return
	}
	if s.isStopping(id) || vm.State != domain.VMStateRunning || vm.DrainDeadline != nil {
		log.Debug("crash monitor: ignoring exit of vm stopped through the api", "id", id, "state", vm.State)
		return
	}
	if running, err := s.runtime.TaskRunning(ctx, id); err == nil && running {
		log.Debug("crash monitor: ignoring exit of an earlier task", "id", id)
		return
	}

	code := int(ev.code)
	reason := domain.ExitReasonForCode(code)
	now := time.Now().UTC()
	s.sweepVMLog(id)
	recorded := false
	if err := s.store.RecordExit(ctx, id, &code, reason, now); err != nil {
		log.Error("crash monitor: record exit", "id", id, "err", err)
	} else {
		recorded = true
		vm.State = domain.VMStateStopped
		vm.StoppedAt = &now
		vm.LastExitCode, vm.ExitReason = &code, reason
	}
	s.publishEvent(s.vmEvent(VMEventExited, vm, &code, reason, now))
	// Reap the exited containerd task so subsequent start/detach calls don't
	// hit lingering task state, also when a pending restart is cancelled.
	if err := s.runtime.Stop(ctx, id); err != nil {
		log.Debug("crash monitor: cleanup exited task", "id", id, "err", err)
	}
	s.syncVM(ctx, vm)
	log.Info("vm exited", "id", id, "name", vm.Name, "exit_code", ev.code, "reason", reason)

	if vm.RestartPolicy != domain.RestartPolicyAlways || vm.StopHold {
		return
	}
	s.noteExited(id, ev.at)
	s.scheduleRestart(ctx, id, &pendingRestart{strategy: vm.RestartStrategy, exitCode: ev.code, recorded: recorded}, false)
}

// scheduleRestart restarts VM id once its strategy's delay has passed,
// replacing any restart already pending. retry says that the previous attempt
// failed.
func (s *VMService) scheduleRestart(ctx context.Context, id string, p *pendingRestart, retry bool) {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	if s.restartsClosed || ctx.Err() != nil {
		return
	}
	if old := s.restartsPending[id]; old != nil {
		old.cancel()
	}
	delay := s.restartDelayLocked(id, p.strategy, retry)
	s.restartsPending[id] = p
	p.cancel = s.clock.after(delay, func() { s.runRestart(ctx, id, p) })
	log.Debug("crash monitor: restart scheduled", "id", id, "delay", delay, "retry", retry)
}

// restartDelayLocked returns the delay before the next restart of VM id. The
// caller holds restartsMu.
func (s *VMService) restartDelayLocked(id string, strategy domain.RestartStrategy, retry bool) time.Duration {
	switch strategy {
	case domain.RestartStrategyFixed:
		return fixedRestartDelay
	case domain.RestartStrategyBackoff:
		b := s.backoffs[id]
		if b == nil {
			b = &backoffState{delay: backoffInitial}
			s.backoffs[id] = b
		}
		delay := b.delay
		b.delay = min(2*delay, backoffMax)
		return delay
	default: // immediate
		if retry {
			return immediateRetryDelay
		}
		return 0
	}
}

// noteStarted records a successful start of VM id for its backoff.
func (s *VMService) noteStarted(id string) {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	if b := s.backoffs[id]; b != nil {
		b.startedAt = s.clock.now()
	}
}

// noteExited resets the backoff of VM id if it had been up long enough at the
// time it exited.
func (s *VMService) noteExited(id string, at time.Time) {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	if b := s.backoffs[id]; b != nil && !b.startedAt.IsZero() && at.Sub(b.startedAt) >= backoffReset {
		delete(s.backoffs, id)
	}
}

// cancelRestart drops the pending restart of VM id. The caller holds the VM's
// lock, so no attempt is running.
func (s *VMService) cancelRestart(id string) {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	if p := s.restartsPending[id]; p != nil {
		p.cancel()
		delete(s.restartsPending, id)
		log.Info("pending restart cancelled", "id", id)
	}
}

// forgetRestarts drops all restart state of a deleted VM.
func (s *VMService) forgetRestarts(id string) {
	s.cancelRestart(id)
	s.restartsMu.Lock()
	delete(s.backoffs, id)
	s.restartsMu.Unlock()
}

// beginRestart turns the pending restart p into a running one. It reports
// false if p was cancelled or replaced, or the daemon is shutting down. Call
// the returned function when the attempt is over.
func (s *VMService) beginRestart(ctx context.Context, id string, p *pendingRestart) (end func(), ok bool) {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	if s.restartsClosed || ctx.Err() != nil || s.restartsPending[id] != p {
		return nil, false
	}
	delete(s.restartsPending, id)
	done := make(chan struct{})
	s.restartsRunning[id] = done
	return func() {
		s.restartsMu.Lock()
		delete(s.restartsRunning, id)
		s.restartsMu.Unlock()
		close(done)
	}, true
}

// runRestart carries out the pending restart p, and schedules another one if it
// fails.
func (s *VMService) runRestart(ctx context.Context, id string, p *pendingRestart) {
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	end, ok := s.beginRestart(ctx, id, p)
	if !ok {
		return
	}
	defer end()

	// Not ctx: a restart that has begun is finished, not cut off halfway.
	rctx, cancel := context.WithTimeout(s.restartsCtx, restartTimeout)
	defer cancel()
	next := *p
	if err := s.restartVM(rctx, id, &next); err != nil {
		log.Error("crash monitor: restart failed", "id", id, "strategy", next.strategy, "err", err)
		s.scheduleRestart(ctx, id, &next, true)
	}
}

// restartVM starts VM id again, unless its stored record no longer calls for
// it. An error means the restart should be retried; p is updated for that. The
// caller holds the VM's lock.
func (s *VMService) restartVM(ctx context.Context, id string, p *pendingRestart) error {
	// Read afresh: the policy, env or image may have changed during the delay.
	vm, err := s.store.Get(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load vm: %w", err)
	}
	if vm.RestartPolicy != domain.RestartPolicyAlways || vm.StopHold || vm.DrainDeadline != nil ||
		(p.recorded && vm.State != domain.VMStateStopped) || s.isStopping(id) {
		log.Info("vm no longer to be restarted", "id", id, "name", vm.Name, "policy", vm.RestartPolicy, "state", vm.State)
		return nil
	}
	p.strategy = vm.RestartStrategy

	if err := s.startAgain(ctx, vm); err != nil {
		if !p.recorded {
			// Mark as stopped so state is honest.
			p.recorded = s.store.UpdateState(ctx, id, domain.VMStateStopped, time.Now().UTC()) == nil
		}
		return err
	}
	s.noteStarted(id)
	vm.State = domain.VMStateRunning
	s.touchActivity(id)
	s.syncVM(ctx, vm)
	log.Info("vm restarted", "id", id, "name", vm.Name, "exit_code", p.exitCode, "strategy", vm.RestartStrategy)
	return nil
}

// startAgain replaces vm's exited task with a new one and records it.
func (s *VMService) startAgain(ctx context.Context, vm *domain.VM) error {
	if err := s.runtime.Stop(ctx, vm.ID); err != nil {
		log.Debug("crash monitor: cleanup exited task before restart", "id", vm.ID, "err", err)
	}
	if err := s.refreshNetworkForStart(ctx, vm); err != nil {
		return fmt.Errorf("refresh network: %w", err)
	}
	if err := s.runtime.Start(ctx, vm.ID, s.buildStartOpts(ctx, vm)...); err != nil {
		return fmt.Errorf("runtime start: %w", err)
	}
	if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, time.Now().UTC()); err != nil {
		// Don't leave a task running that the store has as stopped.
		if stopErr := s.runtime.Stop(ctx, vm.ID); stopErr != nil {
			log.Warn("crash monitor: stop unrecorded task", "id", vm.ID, "err", stopErr)
		}
		return fmt.Errorf("store update: %w", err)
	}
	return nil
}

// closeRestarts cancels the pending restarts, refuses new ones, and returns the
// running ones by VM ID; each channel is closed when its attempt is over.
func (s *VMService) closeRestarts() map[string]<-chan struct{} {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	s.restartsClosed = true
	for id, p := range s.restartsPending {
		p.cancel()
		delete(s.restartsPending, id)
	}
	out := make(map[string]<-chan struct{}, len(s.restartsRunning))
	for id, done := range s.restartsRunning {
		out[id] = done
	}
	return out
}

// finishRestarts waits for the given restarts until ctx ends, then cuts them
// off.
func (s *VMService) finishRestarts(ctx context.Context, running map[string]<-chan struct{}) {
	defer s.restartsCancel()
	for _, done := range running {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	s.restartsCancel()
	timeout := time.After(stopAbandonTimeout)
	for id, done := range running {
		select {
		case <-done:
		case <-timeout:
			log.Warn("shutdown: restart still in progress", "id", id)
			return
		}
	}
}
