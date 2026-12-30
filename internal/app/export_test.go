// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// WithStopClock replaces the time source of stop deadlines.
func WithStopClock(now func() time.Time, after func(time.Duration, func()) func()) func(*VMService) {
	return func(s *VMService) { s.clock = stopClock{now: now, after: after} }
}

// ExitsHandled reports whether the crash monitor is done with every exit event
// it received. A restart may still be pending.
func (s *VMService) ExitsHandled() bool {
	s.exitsMu.Lock()
	defer s.exitsMu.Unlock()
	return len(s.exits) == 0
}

// Stopping reports whether a stop or delete of VM id is still in progress.
func (s *VMService) Stopping(id string) bool { return s.isStopping(id) }

// HealthIdle reports whether no health check is being carried out or acted on.
func (s *VMService) HealthIdle() bool {
	return s.healthActive.Load() == 0
}

func (r checkResult) String() string {
	name := map[checkOutcome]string{
		checkSkipped: "skipped", checkHealthy: "healthy", checkFailed: "failed", checkTimedOut: "timed out", checkError: "error",
	}[r.outcome]
	if r.detail == "" {
		return name
	}
	return name + ": " + r.detail
}

func ProbeHTTP(ctx context.Context, ip string, c *domain.HTTPHealthCheck) string {
	return probeHTTP(ctx, ip, c).String()
}

func ClassifyHTTPError(err error) string { return classifyHTTPError(err).String() }

// VMLockWaiters reports how many callers wait for the start/stop lock of VM id,
// not counting the holder.
func (s *VMService) VMLockWaiters(id string) int {
	s.vmLocksMu.Lock()
	defer s.vmLocksMu.Unlock()
	l := s.vmLocks[id]
	if l == nil {
		return 0
	}
	return l.refs - len(l.ch)
}

// VMLocked reports whether the start/stop lock of VM id is held.
func (s *VMService) VMLocked(id string) bool {
	s.vmLocksMu.Lock()
	defer s.vmLocksMu.Unlock()
	l := s.vmLocks[id]
	return l != nil && len(l.ch) == 1
}

// QueueVMReport queues an outbox report of VM id, as a local change does.
func (s *VMService) QueueVMReport(ctx context.Context, id string) {
	s.enqueueOutbox(ctx, outboxVMKey+id)
}

// LockVM takes the start/stop lock of VM id, as start, stop and rollback do.
func (s *VMService) LockVM(ctx context.Context, id string) (func(), error) { return s.lockVM(ctx, id) }

// StartAgain is the crash monitor's restart of vm.
func (s *VMService) StartAgain(ctx context.Context, vm *domain.VM) error {
	return s.startAgain(ctx, vm)
}

// CheckImportDevices is the import's device check, for a VM owned by owner with tags.
func (s *VMService) CheckImportDevices(p domain.Principal, owner string, tags []string, devices []ManifestDevice) error {
	_, _, err := s.checkImportDevices(s.currentPolicy(), p, owner, tags, devices, false)
	return err
}
