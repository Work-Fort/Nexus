// SPDX-License-Identifier: Apache-2.0
package app

import "time"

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
