// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"fmt"
)

func (c *Config) validatePhase62() error {
	if c.Interactive != nil && c.Interactive.Enabled {
		ic := c.Interactive
		if ic.TotalMemoryGiB <= 0 || ic.DesktopMemoryGiB < 0 || ic.DesktopMemoryGiB >= ic.TotalMemoryGiB {
			return fmt.Errorf("config: interactive: invalid desktop_memory_gib (%d of %d)", ic.DesktopMemoryGiB, ic.TotalMemoryGiB)
		}
		if ic.TotalCores <= 0 || ic.DesktopCores < 0 || ic.DesktopCores >= ic.TotalCores {
			return fmt.Errorf("config: interactive: invalid desktop_cores (%d of %d)", ic.DesktopCores, ic.TotalCores)
		}
		if ic.AwayBorrowMemoryGiB < 0 || ic.AwayBorrowMemoryGiB > ic.DesktopMemoryGiB {
			return fmt.Errorf("config: interactive.away_borrow_memory_gib (%d) must be in [0, %d]", ic.AwayBorrowMemoryGiB, ic.DesktopMemoryGiB)
		}
	}
	if c.RDMA != nil && c.RDMA.Enabled && c.RDMA.BWDurationS < 0 {
		return errors.New("config: rdma.bw_duration_s must not be negative")
	}
	return nil
}
