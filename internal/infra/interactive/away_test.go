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

func TestAwayController_GoAwayAndComeBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	slicePath := filepath.Join(dir, "systemd", "nexus.slice")
	reclaimedCalls := 0

	ctrl := &AwayController{
		Config: domain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   64,
			TotalCores:          16,
			DesktopReserveCores: 8,
			AwayReclaimGiB:      32,
		},
		CgroupRoot:    filepath.Join(dir, "cgroup"),
		DesktopCgroup: "user.slice",
		SlicePath:     slicePath,
		OnReclaim: func(context.Context) ([]string, error) {
			reclaimedCalls++
			return []string{"preempt-job-1"}, nil
		},
	}

	away, err := ctrl.GoAway(context.Background())
	if err != nil {
		t.Fatalf("GoAway: %v", err)
	}
	if away.BorrowedPreemptibleGiB != 32 || away.NexusMemoryGiB != 96 || away.NexusCores != 8 {
		t.Fatalf("unexpected away status: %+v", away)
	}
	reclaimRaw, err := os.ReadFile(filepath.Join(dir, "cgroup", "user.slice", "memory.reclaim"))
	if err != nil || strings.TrimSpace(string(reclaimRaw)) != strconv.FormatInt(32<<30, 10) {
		t.Fatalf("memory.reclaim = %q, %v", string(reclaimRaw), err)
	}
	sliceRaw, err := os.ReadFile(slicePath)
	if err != nil || !strings.Contains(string(sliceRaw), "ManagedOOMMemoryPressure=kill") || !strings.Contains(string(sliceRaw), "MemorySwapMax=0") {
		t.Fatalf("unexpected away slice unit:\n%s (%v)", string(sliceRaw), err)
	}

	back, err := ctrl.ComeBack(context.Background())
	if err != nil {
		t.Fatalf("ComeBack: %v", err)
	}
	if reclaimedCalls != 1 || !slices.Equal(back.EvictedJobIDs, []string{"preempt-job-1"}) || back.NexusMemoryGiB != 64 || back.BorrowedPreemptibleGiB != 0 {
		t.Fatalf("unexpected comeback status: %+v", back)
	}
	restoredSlice, _ := os.ReadFile(slicePath)
	if !strings.Contains(string(restoredSlice), "MemoryMax="+strconv.FormatInt(64<<30, 10)) {
		t.Errorf("restored slice cap not reset to 64 GiB:\n%s", string(restoredSlice))
	}
}
