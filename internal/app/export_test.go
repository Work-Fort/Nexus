// SPDX-License-Identifier: Apache-2.0
package app

import "time"

// WithStopClock replaces the time source of stop deadlines.
func WithStopClock(now func() time.Time, after func(time.Duration, func()) func()) func(*VMService) {
	return func(s *VMService) { s.clock = stopClock{now: now, after: after} }
}
