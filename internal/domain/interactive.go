// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/coreos/go-systemd/v22/unit"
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

// RenderNexusSliceUnit renders a systemd slice unit via coreos/go-systemd/v22/unit configuring
// swap-0 caps and systemd-oomd priority so Nexus workloads are reclaimed before the desktop.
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

	opts := []*unit.UnitOption{
		unit.NewUnitOption("Unit", "Description", fmt.Sprintf("Nexus Workloads Slice (%s - %s)", slice, mode)),
		unit.NewUnitOption("Slice", "MemoryMax", strconv.FormatInt(memBytes, 10)),
		unit.NewUnitOption("Slice", "MemorySwapMax", "0"),
		unit.NewUnitOption("Slice", "CPUQuota", strconv.Itoa(cpuQuotaPct)+"%"),
		unit.NewUnitOption("Slice", "ManagedOOMMemoryPressure", "kill"),
		unit.NewUnitOption("Slice", "ManagedOOMMemoryPressureLimit", "50%"),
		unit.NewUnitOption("Slice", "OOMScoreAdjust", "500"),
	}
	b, err := io.ReadAll(unit.Serialize(opts))
	if err != nil {
		return "", fmt.Errorf("serialize slice unit: %w", err)
	}
	return string(b), nil
}
