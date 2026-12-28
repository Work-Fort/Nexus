// SPDX-License-Identifier: Apache-2.0
package interactive

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/coreos/go-systemd/v22/unit"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// RenderNexusSliceUnit renders a systemd slice unit via coreos/go-systemd/v22/unit configuring
// swap-0 caps and systemd-oomd priority so Nexus workloads are reclaimed before the desktop.
func RenderNexusSliceUnit(cfg domain.InteractiveNodeConfig, mode domain.InteractiveMode) (string, error) {
	memGiB, cores, _, err := domain.EffectiveLimits(cfg, mode)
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
