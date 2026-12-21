// SPDX-License-Identifier: Apache-2.0

// Package interactive manages workstation resource isolation (`nexus.slice`, `systemd-oomd`)
// and lending part of the desktop memory reserve to preemptible cluster jobs.
package interactive

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// LendStatus summarizes whether the workstation lends memory and how much preemptible jobs borrow.
type LendStatus struct {
	Mode                   domain.InteractiveMode `json:"mode"`
	NexusMemoryGiB         int                    `json:"nexus_memory_gib"`
	NexusCores             int                    `json:"nexus_cores"`
	BorrowedPreemptibleGiB int                    `json:"borrowed_preemptible_gib"`
	EvictedJobIDs          []string               `json:"evicted_job_ids,omitempty"`
}

// LendController switches an interactive node between ModeReserved and ModeLending.
type LendController struct {
	mu            sync.Mutex
	Config        domain.InteractiveNodeConfig
	CgroupRoot    string
	DesktopCgroup string
	SlicePath     string
	OnReclaim     func(ctx context.Context) ([]string, error)
}

func (c *LendController) cgroupRoot() string {
	if strings.TrimSpace(c.CgroupRoot) != "" {
		return c.CgroupRoot
	}
	return "/sys/fs/cgroup"
}

func (c *LendController) desktopCgroup() string {
	if strings.TrimSpace(c.DesktopCgroup) != "" {
		return strings.TrimPrefix(c.DesktopCgroup, "/")
	}
	return "user.slice"
}

// LendMemory writes cgroup memory.reclaim on the desktop cgroup, updates nexus.slice's cap,
// and returns the extra GiB available exclusively for preemptible backfill jobs.
func (c *LendController) LendMemory(_ context.Context) (LendStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	memGiB, cores, borrowed, err := domain.EffectiveLimits(c.Config, domain.ModeLending)
	if err != nil {
		return LendStatus{}, err
	}

	reclaimPath := filepath.Join(c.cgroupRoot(), c.desktopCgroup(), "memory.reclaim")
	if err := os.MkdirAll(filepath.Dir(reclaimPath), 0o755); err != nil {
		return LendStatus{}, fmt.Errorf("create cgroup parent dir: %w", err)
	}
	reclaimBytes := int64(borrowed) << 30
	if err := os.WriteFile(reclaimPath, []byte(strconv.FormatInt(reclaimBytes, 10)+"\n"), 0o644); err != nil {
		return LendStatus{}, fmt.Errorf("write memory.reclaim %s: %w", reclaimPath, err)
	}

	if c.SlicePath != "" {
		unit, err := domain.RenderNexusSliceUnit(c.Config, domain.ModeLending)
		if err != nil {
			return LendStatus{}, err
		}
		if err := os.MkdirAll(filepath.Dir(c.SlicePath), 0o755); err != nil {
			return LendStatus{}, err
		}
		if err := os.WriteFile(c.SlicePath, []byte(unit), 0o644); err != nil {
			return LendStatus{}, err
		}
	}

	return LendStatus{
		Mode:                   domain.ModeLending,
		NexusMemoryGiB:         memGiB,
		NexusCores:             cores,
		BorrowedPreemptibleGiB: borrowed,
	}, nil
}

// ReclaimMemory triggers OnReclaim to evict preemptible jobs using borrowed capacity and restores
// nexus.slice to the normal ModeReserved reservation.
func (c *LendController) ReclaimMemory(ctx context.Context) (LendStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	memGiB, cores, borrowed, err := domain.EffectiveLimits(c.Config, domain.ModeReserved)
	if err != nil {
		return LendStatus{}, err
	}

	var evicted []string
	if c.OnReclaim != nil {
		evicted, err = c.OnReclaim(ctx)
		if err != nil {
			return LendStatus{}, fmt.Errorf("reclaim borrowed workloads: %w", err)
		}
	}

	if c.SlicePath != "" {
		unit, err := domain.RenderNexusSliceUnit(c.Config, domain.ModeReserved)
		if err != nil {
			return LendStatus{}, err
		}
		if err := os.MkdirAll(filepath.Dir(c.SlicePath), 0o755); err != nil {
			return LendStatus{}, err
		}
		if err := os.WriteFile(c.SlicePath, []byte(unit), 0o644); err != nil {
			return LendStatus{}, err
		}
	}

	return LendStatus{
		Mode:                   domain.ModeReserved,
		NexusMemoryGiB:         memGiB,
		NexusCores:             cores,
		BorrowedPreemptibleGiB: borrowed,
		EvictedJobIDs:          evicted,
	}, nil
}
