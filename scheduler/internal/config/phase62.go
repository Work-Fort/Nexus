// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"fmt"
	"path/filepath"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// NFSMountSpecs converts configured NFS mounts into validated rootdomain specs.
func (c *Config) NFSMountSpecs() []rootdomain.NFSMountSpec {
	if c.Storage == nil || len(c.Storage.NFSMounts) == 0 {
		return nil
	}
	out := make([]rootdomain.NFSMountSpec, 0, len(c.Storage.NFSMounts))
	for _, m := range c.Storage.NFSMounts {
		out = append(out, rootdomain.NFSMountSpec{
			Name:         m.Name,
			Server:       m.Server,
			ExportPath:   m.ExportPath,
			MountPoint:   m.MountPoint,
			Transport:    rootdomain.NFSTransport(m.Transport),
			Port:         m.Port,
			ReadOnly:     m.ReadOnly,
			RDMAIBDev:    m.RDMAIBDev,
			ExtraOptions: append([]string(nil), m.ExtraOptions...),
		})
	}
	return out
}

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
	if c.RDMA != nil && c.RDMA.LinkHealthIntervalS < 0 {
		return errors.New("config: rdma.link_health_interval_s must not be negative")
	}
	if c.Storage != nil {
		for i, r := range c.Storage.ReplicationReceiveRoots {
			if !filepath.IsAbs(r) {
				return fmt.Errorf("config: storage.replication_receive_roots[%d] %q must be absolute", i, r)
			}
		}
		for _, spec := range c.NFSMountSpecs() {
			if err := spec.Validate(); err != nil {
				return fmt.Errorf("config: storage.nfs_mounts: %w", err)
			}
		}
	}
	return nil
}
