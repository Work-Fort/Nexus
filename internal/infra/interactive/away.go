// SPDX-License-Identifier: Apache-2.0

// Package interactive manages workstation resource isolation (`nexus.slice`, `systemd-oomd`)
// and away-mode desktop memory reclamation for preemptible cluster backfill.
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

// AwayStatus summarizes the workstation's active interactive mode and borrowed capacity.
type AwayStatus struct {
	Mode                   domain.InteractiveMode `json:"mode"`
	NexusMemoryGiB         int                    `json:"nexus_memory_gib"`
	NexusCores             int                    `json:"nexus_cores"`
	BorrowedPreemptibleGiB int                    `json:"borrowed_preemptible_gib"`
	EvictedJobIDs          []string               `json:"evicted_job_ids,omitempty"`
}

// AwayController switches an interactive node between ModePresent and ModeAway.
type AwayController struct {
	mu            sync.Mutex
	Config        domain.InteractiveNodeConfig
	CgroupRoot    string
	DesktopCgroup string
	SlicePath     string
	OnReclaim     func(ctx context.Context) ([]string, error)
}

func (c *AwayController) cgroupRoot() string {
	if strings.TrimSpace(c.CgroupRoot) != "" {
		return c.CgroupRoot
	}
	return "/sys/fs/cgroup"
}

func (c *AwayController) desktopCgroup() string {
	if strings.TrimSpace(c.DesktopCgroup) != "" {
		return strings.TrimPrefix(c.DesktopCgroup, "/")
	}
	return "user.slice"
}

// GoAway writes cgroup memory.reclaim on the desktop cgroup, updates nexus.slice's cap,
// and returns the extra GiB available exclusively for preemptible backfill jobs.
func (c *AwayController) GoAway(_ context.Context) (AwayStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	memGiB, cores, borrowed, err := domain.EffectiveLimits(c.Config, domain.ModeAway)
	if err != nil {
		return AwayStatus{}, err
	}

	reclaimPath := filepath.Join(c.cgroupRoot(), c.desktopCgroup(), "memory.reclaim")
	if err := os.MkdirAll(filepath.Dir(reclaimPath), 0o755); err != nil {
		return AwayStatus{}, fmt.Errorf("create cgroup parent dir: %w", err)
	}
	reclaimBytes := int64(borrowed) << 30
	if err := os.WriteFile(reclaimPath, []byte(strconv.FormatInt(reclaimBytes, 10)+"\n"), 0o644); err != nil {
		return AwayStatus{}, fmt.Errorf("write memory.reclaim %s: %w", reclaimPath, err)
	}

	if c.SlicePath != "" {
		unit, err := domain.RenderNexusSliceUnit(c.Config, domain.ModeAway)
		if err != nil {
			return AwayStatus{}, err
		}
		if err := os.MkdirAll(filepath.Dir(c.SlicePath), 0o755); err != nil {
			return AwayStatus{}, err
		}
		if err := os.WriteFile(c.SlicePath, []byte(unit), 0o644); err != nil {
			return AwayStatus{}, err
		}
	}

	return AwayStatus{
		Mode:                   domain.ModeAway,
		NexusMemoryGiB:         memGiB,
		NexusCores:             cores,
		BorrowedPreemptibleGiB: borrowed,
	}, nil
}

// ComeBack triggers OnReclaim to evict preemptible jobs using borrowed capacity and restores
// nexus.slice to the normal ModePresent reservation.
func (c *AwayController) ComeBack(ctx context.Context) (AwayStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	memGiB, cores, borrowed, err := domain.EffectiveLimits(c.Config, domain.ModePresent)
	if err != nil {
		return AwayStatus{}, err
	}

	var evicted []string
	if c.OnReclaim != nil {
		evicted, err = c.OnReclaim(ctx)
		if err != nil {
			return AwayStatus{}, fmt.Errorf("reclaim borrowed workloads: %w", err)
		}
	}

	if c.SlicePath != "" {
		unit, err := domain.RenderNexusSliceUnit(c.Config, domain.ModePresent)
		if err != nil {
			return AwayStatus{}, err
		}
		if err := os.MkdirAll(filepath.Dir(c.SlicePath), 0o755); err != nil {
			return AwayStatus{}, err
		}
		if err := os.WriteFile(c.SlicePath, []byte(unit), 0o644); err != nil {
			return AwayStatus{}, err
		}
	}

	return AwayStatus{
		Mode:                   domain.ModePresent,
		NexusMemoryGiB:         memGiB,
		NexusCores:             cores,
		BorrowedPreemptibleGiB: borrowed,
		EvictedJobIDs:          evicted,
	}, nil
}
