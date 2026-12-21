// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ShmThresholds sets when the shm-space check reports degraded or unhealthy.
// Each level is reached when /dev/shm's available space falls below the
// smaller of its percentage of the total size and its byte count; a zero
// field leaves only the other one.
type ShmThresholds struct {
	WarnPct       float64
	WarnBytes     uint64
	CriticalPct   float64
	CriticalBytes uint64
}

// DefaultShmThresholds warns below min(15%, 4 GiB) and is critical below
// min(5%, 1 GiB) of /dev/shm.
func DefaultShmThresholds() ShmThresholds {
	return ShmThresholds{WarnPct: 15, WarnBytes: 4 * gib, CriticalPct: 5, CriticalBytes: gib}
}

func threshold(total uint64, pct float64, bytes uint64) uint64 {
	var byPct uint64
	if pct > 0 {
		byPct = uint64(float64(total) * pct / 100)
	}
	switch {
	case pct <= 0:
		return bytes
	case bytes == 0:
		return byPct
	}
	return min(byPct, bytes)
}

// ShmSpaceCheck watches /dev/shm, which backs Kata guest memory: once it is
// full, every running Kata VM faults. It also warns when the running Kata VMs
// declare more memory than /dev/shm holds.
type ShmSpaceCheck struct {
	probe     domain.HostMemoryProbe
	interval  time.Duration
	limits    ShmThresholds
	committed atomic.Pointer[func(context.Context) (uint64, error)]
}

// NewShmSpaceCheck returns the shm-space health check.
func NewShmSpaceCheck(probe domain.HostMemoryProbe, interval time.Duration, limits ShmThresholds) *ShmSpaceCheck {
	return &ShmSpaceCheck{probe: probe, interval: interval, limits: limits}
}

// SetKataMemory sets how the check reads the running Kata VMs' declared
// memory in bytes; until then it doesn't check for overcommit.
func (c *ShmSpaceCheck) SetKataMemory(f func(context.Context) (uint64, error)) {
	c.committed.Store(&f)
}

// Name returns the health check identifier.
func (c *ShmSpaceCheck) Name() string { return "shm-space" }

// Interval returns how often the check should run.
func (c *ShmSpaceCheck) Interval() time.Duration { return c.interval }

// Check inspects /dev/shm's free space.
func (c *ShmSpaceCheck) Check(ctx context.Context) CheckResult {
	if c.probe == nil {
		return CheckResult{Status: StatusHealthy, Message: "not checked"}
	}
	shm, err := c.probe.Shm(ctx)
	if err != nil {
		return CheckResult{Status: StatusDegraded, Message: fmt.Sprintf("/dev/shm unavailable: %v", err)}
	}
	if shm.TotalBytes == 0 {
		return CheckResult{Status: StatusDegraded, Message: "/dev/shm has size 0"}
	}
	msg := fmt.Sprintf("%s of %s free", formatBytes(shm.AvailableBytes), formatBytes(shm.TotalBytes))
	status := StatusHealthy
	switch {
	case shm.AvailableBytes < threshold(shm.TotalBytes, c.limits.CriticalPct, c.limits.CriticalBytes):
		status, msg = StatusUnhealthy, "critically low: "+msg
	case shm.AvailableBytes < threshold(shm.TotalBytes, c.limits.WarnPct, c.limits.WarnBytes):
		status, msg = StatusDegraded, "low: "+msg
	}
	if f := c.committed.Load(); f != nil && *f != nil {
		if committed, err := (*f)(ctx); err == nil && committed > shm.TotalBytes {
			msg += fmt.Sprintf("; running Kata VMs declare %s memory, more than /dev/shm holds", formatBytes(committed))
			if status == StatusHealthy {
				status = StatusDegraded
			}
		}
	}
	return CheckResult{Status: status, Message: msg}
}

// RunningKataMemory returns the declared memory in bytes of this node's
// running Kata VMs. It leaves out the memory reserved for stopped reserve-memory
// VMs, which take up no /dev/shm.
func (s *VMService) RunningKataMemory(ctx context.Context) (uint64, error) {
	return s.kataMemory(ctx, "", false)
}
