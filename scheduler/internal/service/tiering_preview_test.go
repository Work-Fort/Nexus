package service

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
)

// With tiering off and both roots configured, the status previews: the units, their last use,
// why a unit is kept and the order they would be retired in. Nothing is moved.
func TestTierPreviewWhileOff(t *testing.T) {
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.setAge(f.fast, "b", 4*time.Hour)
	f.put(f.fast, "d/w.bin", 40)
	f.setAge(f.fast, "d", time.Minute) // still being written
	f.job(domain.JobRunning, "c")      // a running job needs c
	f.pol.Disk.Tiering.Enabled = false
	tr := newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
	if tr.on() {
		t.Fatal("tiering must stay off")
	}
	st := tr.status(f.ctx)
	if st == nil || !st.Preview {
		t.Fatalf("no preview: %+v", st)
	}
	got := map[string]domain.TierPreviewUnit{}
	for _, u := range st.Units {
		got[u.Rel] = u
	}
	if got["a"].RetireOrder != 1 || got["b"].RetireOrder != 2 {
		t.Errorf("order: a=%d b=%d", got["a"].RetireOrder, got["b"].RetireOrder)
	}
	if got["c"].RetireOrder != 0 || !strings.Contains(got["c"].Pin, "job") {
		t.Errorf("c: %+v", got["c"])
	}
	if got["d"].RetireOrder != 0 || !strings.Contains(got["d"].Pin, "changed in the last") {
		t.Errorf("d: %+v", got["d"])
	}
	if st.Units[0].Rel != "a" || got["a"].Bytes != 40 {
		t.Errorf("first: %+v", st.Units)
	}
	if len(f.tierLog()) != 0 {
		t.Errorf("a preview ran something: %v", f.tierLog())
	}
}
