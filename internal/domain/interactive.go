// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"strings"
)

// InteractiveMode tracks whether an interactive workstation user is actively present or away.
type InteractiveMode string

const (
	ModePresent InteractiveMode = "present"
	ModeAway    InteractiveMode = "away"
)

// InteractiveNodeConfig defines fixed desktop resource reservations on an interactive workstation.
type InteractiveNodeConfig struct {
	TotalMemoryGiB      int    `json:"total_memory_gib"`
	DesktopReserveGiB   int    `json:"desktop_reserve_gib"`
	TotalCores          int    `json:"total_cores"`
	DesktopReserveCores int    `json:"desktop_reserve_cores"`
	SliceName           string `json:"slice_name,omitempty"`
	AwayReclaimGiB      int    `json:"away_reclaim_gib,omitempty"`
}

// Validate checks interactive node resource boundaries.
func (c InteractiveNodeConfig) Validate() error {
	if c.TotalMemoryGiB <= 0 || c.DesktopReserveGiB < 0 || c.DesktopReserveGiB >= c.TotalMemoryGiB {
		return fmt.Errorf("invalid desktop memory reserve (%d of %d GiB): %w", c.DesktopReserveGiB, c.TotalMemoryGiB, ErrValidation)
	}
	if c.TotalCores <= 0 || c.DesktopReserveCores < 0 || c.DesktopReserveCores >= c.TotalCores {
		return fmt.Errorf("invalid desktop core reserve (%d of %d cores): %w", c.DesktopReserveCores, c.TotalCores, ErrValidation)
	}
	if c.AwayReclaimGiB < 0 || c.AwayReclaimGiB > c.DesktopReserveGiB {
		return fmt.Errorf("away_reclaim_gib (%d) must be in [0,%d]: %w", c.AwayReclaimGiB, c.DesktopReserveGiB, ErrValidation)
	}
	return nil
}

// EffectiveLimits computes nexus.slice's memory cap, CPU cores, and borrowed preemptible GiB.
func EffectiveLimits(cfg InteractiveNodeConfig, mode InteractiveMode) (nexusMemGiB, nexusCores, borrowedPreemptGiB int, err error) {
	if err := cfg.Validate(); err != nil {
		return 0, 0, 0, err
	}
	baseMem := cfg.TotalMemoryGiB - cfg.DesktopReserveGiB
	baseCores := cfg.TotalCores - cfg.DesktopReserveCores
	if mode == ModeAway {
		borrowed := cfg.AwayReclaimGiB
		if borrowed == 0 {
			borrowed = cfg.DesktopReserveGiB / 2
		}
		return baseMem + borrowed, baseCores, borrowed, nil
	}
	return baseMem, baseCores, 0, nil
}

// RenderNexusSliceUnit renders a systemd slice unit configuring swap-0 caps and systemd-oomd priority
// so Nexus workloads are reclaimed before interactive desktop processes.
func RenderNexusSliceUnit(cfg InteractiveNodeConfig, mode InteractiveMode) (string, error) {
	memGiB, cores, _, err := EffectiveLimits(cfg, mode)
	if err != nil {
		return "", err
	}
	slice := strings.TrimSpace(cfg.SliceName)
	if slice == "" {
		slice = "nexus.slice"
	}
	memBytes := int64(memGiB) << 30
	cpuQuotaPct := cores * 100
	return fmt.Sprintf(`# Managed by Nexus (%s)
[Unit]
Description=Nexus Workloads Slice (%s)

[Slice]
MemoryMax=%d
MemorySwapMax=0
CPUQuota=%d%%
ManagedOOMMemoryPressure=kill
ManagedOOMMemoryPressureLimit=50%%
OOMScoreAdjust=500
`, slice, mode, memBytes, cpuQuotaPct), nil
}
