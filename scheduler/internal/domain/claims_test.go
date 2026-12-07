package domain_test

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The room for one more job in each pool, from the queue's memory block: kept workspaces count
// as free, a pool caps its side, and the job holding the main lane takes its claim off the
// models room (the baseline's claim is replaced instead).
func TestPoolRooms(t *testing.T) {
	for name, c := range map[string]struct {
		claims         domain.MemoryClaims
		models, builds float64
	}{
		"idle, baseline up": {domain.MemoryClaims{UsableGiB: 60, Main: "baseline", MainGiB: 16, FreeGiB: 44}, 60, 44},
		"a build and kept workspaces": {domain.MemoryClaims{UsableGiB: 60, Main: "baseline", MainGiB: 16, Builds: 1, BuildsGiB: 24, KeptGiB: 6, FreeGiB: 14},
			36, 20},
		"a main job holds the lane": {domain.MemoryClaims{UsableGiB: 60, Main: "m1", MainGiB: 40, FreeGiB: 20}, 20, 20},
		"pools": {domain.MemoryClaims{UsableGiB: 112, Main: "baseline", MainGiB: 40, Builds: 1, BuildsGiB: 24, KeptGiB: 10, FreeGiB: 38, ModelsPoolGiB: 64, BuildsPoolGiB: 48},
			64, 24},
		"full": {domain.MemoryClaims{UsableGiB: 60, Main: "m1", MainGiB: 40, BuildsGiB: 30, FreeGiB: -10}, 0, 0},
	} {
		if m, b := c.claims.ModelsRoom(), c.claims.BuildsRoom(); m.FreeGiB != c.models || b.FreeGiB != c.builds {
			t.Errorf("%s: models %+v, builds %+v; want %g and %g free", name, m, b, c.models, c.builds)
		}
	}
}
