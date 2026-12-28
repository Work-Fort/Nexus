// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
)

// InteractiveMode tracks whether an interactive workstation keeps its full desktop memory reserve
// or lends part of it to preemptible jobs.
type InteractiveMode string

const (
	ModeReserved InteractiveMode = "reserved"
	ModeLending  InteractiveMode = "lending"
)

// InteractiveNodeConfig defines fixed desktop resource reservations on an interactive workstation.
type InteractiveNodeConfig struct {
	TotalMemoryGiB      int    `json:"total_memory_gib"`
	DesktopReserveGiB   int    `json:"desktop_reserve_gib"`
	TotalCores          int    `json:"total_cores"`
	DesktopReserveCores int    `json:"desktop_reserve_cores"`
	SliceName           string `json:"slice_name,omitempty"`
	LendMemoryGiB       int    `json:"lend_memory_gib,omitempty"`
}

// Validate checks interactive node resource boundaries.
func (c InteractiveNodeConfig) Validate() error {
	if c.TotalMemoryGiB <= 0 || c.DesktopReserveGiB < 0 || c.DesktopReserveGiB >= c.TotalMemoryGiB {
		return fmt.Errorf("invalid desktop memory reserve (%d of %d GiB): %w", c.DesktopReserveGiB, c.TotalMemoryGiB, ErrValidation)
	}
	if c.TotalCores <= 0 || c.DesktopReserveCores < 0 || c.DesktopReserveCores >= c.TotalCores {
		return fmt.Errorf("invalid desktop core reserve (%d of %d cores): %w", c.DesktopReserveCores, c.TotalCores, ErrValidation)
	}
	if c.LendMemoryGiB < 0 || c.LendMemoryGiB > c.DesktopReserveGiB {
		return fmt.Errorf("lend_memory_gib (%d) must be in [0,%d]: %w", c.LendMemoryGiB, c.DesktopReserveGiB, ErrValidation)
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
	if mode == ModeLending {
		borrowed := cfg.LendMemoryGiB
		if borrowed == 0 {
			borrowed = cfg.DesktopReserveGiB / 2
		}
		return baseMem + borrowed, baseCores, borrowed, nil
	}
	return baseMem, baseCores, 0, nil
}
