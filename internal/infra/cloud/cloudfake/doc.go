// SPDX-License-Identifier: Apache-2.0

// Package cloudfake provides in-memory fakes of a cloud workload runtime
// (domain.WorkloadRuntime with domain.LogStreamer and domain.StatusDetailer)
// and of a staging store (domain.StagingStore), for tests. Neither makes a
// network call. Time comes from an injected clock, and every operation can be
// made to fail, so tests drive provider states, lagging lookups, lost tasks,
// credential lifetimes and size limits without real time, money or accounts.
package cloudfake

import "time"

// Clock returns the current time. Tests inject a fake clock.
type Clock func() time.Time
