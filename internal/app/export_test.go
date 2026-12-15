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
