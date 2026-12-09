package service

import (
	"testing"
	"time"
)

func TestStaleList(t *testing.T) {
	t.Parallel()
	now := time.Now()
	got := staleList(now, []readAge{
		{"gpu", now.Add(-9 * time.Second), gpuIdleCache},           // under the minimum: fresh
		{"engine", now.Add(-42 * time.Second), engineProbeHealthy}, // old
		{"unit", now.Add(-80 * time.Second), 30 * time.Second},     // under 3 times its interval: fresh
		{"never", time.Time{}, time.Second},                        // never made: no age
	})
	if len(got) != 1 || got[0].Name != "engine" || got[0].AgeSeconds != 42 {
		t.Errorf("stale = %+v", got)
	}
	if got := staleList(now, []readAge{{"unit", now.Add(-100 * time.Second), 30 * time.Second}}); len(got) != 1 || got[0].AgeSeconds != 100 {
		t.Errorf("a unit reading 100 s old: %+v", got)
	}
}
