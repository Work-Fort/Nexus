// SPDX-License-Identifier: Apache-2.0
package interactive

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestRenderNexusSliceUnit(t *testing.T) {
	cfg := domain.InteractiveNodeConfig{TotalMemoryGiB: 128, DesktopReserveGiB: 32, TotalCores: 16, DesktopReserveCores: 4}
	got, err := RenderNexusSliceUnit(cfg, domain.ModeReserved)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Unit]\nDescription=Nexus Workloads Slice (nexus.slice - reserved)\n",
		"MemoryMax=" + "103079215104" + "\n",
		"MemorySwapMax=0\n",
		"CPUQuota=1200%\n",
		"ManagedOOMMemoryPressure=kill\n",
		"OOMScoreAdjust=500\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unit missing %q:\n%s", want, got)
		}
	}
	if _, err := RenderNexusSliceUnit(domain.InteractiveNodeConfig{}, domain.ModeReserved); err == nil {
		t.Error("invalid config was rendered")
	}
}
