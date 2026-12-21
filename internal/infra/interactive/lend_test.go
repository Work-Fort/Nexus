// SPDX-License-Identifier: Apache-2.0
package interactive

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestLendController_LendAndReclaim(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	slicePath := filepath.Join(dir, "systemd", "nexus.slice")
	reclaimedCalls := 0

	ctrl := &LendController{
		Config: domain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   64,
			TotalCores:          16,
			DesktopReserveCores: 8,
			LendMemoryGiB:       32,
		},
		CgroupRoot:    filepath.Join(dir, "cgroup"),
		DesktopCgroup: "user.slice",
		SlicePath:     slicePath,
		OnReclaim: func(context.Context) ([]string, error) {
			reclaimedCalls++
			return []string{"preempt-job-1"}, nil
		},
	}

	lent, err := ctrl.LendMemory(context.Background())
	if err != nil {
		t.Fatalf("LendMemory: %v", err)
	}
	if lent.BorrowedPreemptibleGiB != 32 || lent.NexusMemoryGiB != 96 || lent.NexusCores != 8 {
		t.Fatalf("unexpected lent status: %+v", lent)
	}
	reclaimRaw, err := os.ReadFile(filepath.Join(dir, "cgroup", "user.slice", "memory.reclaim"))
	if err != nil || strings.TrimSpace(string(reclaimRaw)) != strconv.FormatInt(32<<30, 10) {
		t.Fatalf("memory.reclaim = %q, %v", string(reclaimRaw), err)
	}
	sliceRaw, err := os.ReadFile(slicePath)
	if err != nil || !strings.Contains(string(sliceRaw), "ManagedOOMMemoryPressure=kill") || !strings.Contains(string(sliceRaw), "MemorySwapMax=0") {
		t.Fatalf("unexpected lending slice unit:\n%s (%v)", string(sliceRaw), err)
	}

	reclaimed, err := ctrl.ReclaimMemory(context.Background())
	if err != nil {
		t.Fatalf("ReclaimMemory: %v", err)
	}
	if reclaimedCalls != 1 || !slices.Equal(reclaimed.EvictedJobIDs, []string{"preempt-job-1"}) || reclaimed.NexusMemoryGiB != 64 || reclaimed.BorrowedPreemptibleGiB != 0 {
		t.Fatalf("unexpected reclaim status: %+v", reclaimed)
	}
	restoredSlice, _ := os.ReadFile(slicePath)
	if !strings.Contains(string(restoredSlice), "MemoryMax="+strconv.FormatInt(64<<30, 10)) {
		t.Errorf("restored slice cap not reset to 64 GiB:\n%s", string(restoredSlice))
	}
}
