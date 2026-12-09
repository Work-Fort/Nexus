package service

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// With tiering off and both roots configured, the status previews: the units, their last use,
// why a unit is kept and the order they would be retired in. Nothing is moved.
func TestTierPreviewWhileOff(t *testing.T) {
	t.Parallel()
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

// inlineJob stores a job with an inline server block (no engine) that names its model by the
// path the baseline server's container sees, and gives it the times of its life.
func (f *tierFix) inlineJob(state domain.JobState, model string, started, finished *time.Time) *domain.Job {
	f.t.Helper()
	j := &domain.Job{Owner: "o", Spec: domain.JobSpec{Owner: "o", Server: domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--model": {Value: "/models/" + model + "/w.bin"}, "--ctx-size": {Value: "4096"}}}}}
	if err := f.store.CreateJob(f.ctx, j); err != nil {
		f.t.Fatal(err)
	}
	if state != domain.JobPending {
		if err := f.store.SetJobState(f.ctx, j.ID, state); err != nil {
			f.t.Fatal(err)
		}
	}
	j.StartedAt, j.FinishedAt = started, finished
	if err := f.store.UpdateJob(f.ctx, j); err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *tierFix) offTierer() *tierer {
	f.pol.Disk.Tiering.Enabled = false
	f.pol.Disk.BaselineModels = domain.ModelsMount{Host: f.fast, Container: "/models"}
	return newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
}

// A job that named its model by a container path used it: the unit's last use is the end of the
// job (now while it runs), not the time of its files, and the order follows. A running or queued
// job pins its unit, an absolute keep entry pins its unit, and one that matches nothing is a warning.
func TestTierPreviewUsesJobHistory(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	for _, m := range []string{"a", "b", "c", "d", "e", "g"} {
		f.put(f.fast, m+"/w.bin", 40)
		f.setAge(f.fast, m, 3*time.Hour)
	}
	f.setAge(f.fast, "e", 4*time.Hour)
	ago := func(d time.Duration) *time.Time { at := f.now.Add(-d); return &at }
	f.inlineJob(domain.JobDone, "b", ago(5*time.Hour), ago(30*time.Minute))
	f.inlineJob(domain.JobFailed, "d", ago(5*time.Hour), ago(2*time.Hour))
	f.inlineJob(domain.JobRunning, "c", ago(time.Hour), nil)
	f.inlineJob(domain.JobPending, "g", nil, nil) // queued: needed, not used
	f.inlineJob(domain.JobFailed, "e", nil, nil)  // failed before it started: never loaded
	f.pol.Disk.Tiering.Keep = []string{f.fast + "/a", f.fast + "/missing"}
	tr := f.offTierer()
	st := tr.status(f.ctx)
	if st == nil || !st.Preview {
		t.Fatalf("no preview: %+v", st)
	}
	got := map[string]domain.TierPreviewUnit{}
	var order []string
	for _, u := range st.Units {
		got[u.Rel] = u
		if u.RetireOrder > 0 {
			order = append(order, u.Rel)
		}
	}
	if strings.Join(order, ",") != "e,d,b" {
		t.Errorf("retire order %v, want e,d,b (e by its files, d and b by their jobs)", order)
	}
	if u := got["b"]; u.LastFrom != "job" || !u.LastUse.Equal(f.now.Add(-30*time.Minute)) {
		t.Errorf("b: %+v", u)
	}
	if u := got["d"]; u.LastFrom != "job" || !u.LastUse.Equal(f.now.Add(-2*time.Hour)) {
		t.Errorf("d: %+v", u)
	}
	if u := got["e"]; u.LastFrom != "files" {
		t.Errorf("e: %+v", u)
	}
	if u := got["c"]; u.LastFrom != "job" || !u.LastUse.Equal(f.now) || !strings.Contains(u.Pin, "job") {
		t.Errorf("c runs now: %+v", u)
	}
	if u := got["g"]; !strings.Contains(u.Pin, "job") || u.LastFrom != "files" {
		t.Errorf("g is queued: %+v", u)
	}
	if u := got["a"]; !strings.Contains(u.Pin, "keep") {
		t.Errorf("a is kept by an absolute entry: %+v", u)
	}
	if len(st.Warnings) != 1 || st.Warnings[0] != "keep entry missing matches no unit on models" {
		t.Errorf("warnings: %v", st.Warnings)
	}
}

// The same mapping serves the pin and the stage-in: a job with an inline server block that
// names a model in cold storage has it staged, and the unit it needs is never retired for room.
func TestTierInlineServerBlockIsStagedAndPinned(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.fast, "have/w.bin", 10)
	f.put(f.cold, "gone/w.bin", 30)
	f.pol.Disk.BaselineModels = domain.ModelsMount{Host: f.fast, Container: "/models"}
	tr := newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Notifier: f.note, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
	tr.poll = time.Hour
	job := f.inlineJob(domain.JobPending, "gone", nil, nil)
	if err := tr.stage(f.ctx, job); err != nil {
		t.Fatal(err)
	}
	if !f.exists(f.fast, "gone/w.bin") {
		t.Error("the model of an inline server block was not staged")
	}
	f.inlineJob(domain.JobPending, "have", nil, nil)
	units, _ := tr.fastUnits(f.ctx)
	pins, err := tr.pinned(f.ctx, units)
	if err != nil || !pins["have"] || !pins["gone"] {
		t.Errorf("pins: %v %v", pins, err)
	}
	// a model that is nowhere fails the job as for an engine
	missing := f.inlineJob(domain.JobPending, "nowhere", nil, nil)
	if err := tr.stage(f.ctx, missing); err == nil {
		t.Error("a model that is nowhere did not fail")
	}
}

// Without baseline.models_root_host the daemon cannot map an inline block's container paths: it
// says so, once, and guesses nothing.
func TestTierWarnsWithoutTheBaselineMount(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.fast, "a/w.bin", 10)
	f.pol.Disk.Tiering.Enabled = false
	tr := newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
	st := tr.status(f.ctx)
	if len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "baseline.models_root_host is not set") {
		t.Errorf("warnings: %v", st.Warnings)
	}
	if got := tr.needs(f.inlineJob(domain.JobPending, "a", nil, nil).Spec.Server); got != nil {
		t.Errorf("a container path was guessed: %v", got)
	}
}

// While tiering is on the status lists the same units, pins and retire order as the preview, with
// a unit a peer holds shown as held, and the order is the one the retire step then follows.
func TestTierStatusListsUnitsWhileOn(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.setAge(f.fast, "b", 4*time.Hour)
	f.pol.Disk.Tiering.Serve = []string{"fast"}
	f.tier = newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Notifier: f.note, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
	f.tier.poll = time.Hour
	job := f.job(domain.JobRunning, "c")
	if _, err := f.tier.TierHold(f.ctx, "fast", "a", "store"); err != nil {
		t.Fatal(err)
	}
	st := f.tier.status(f.ctx)
	if st == nil || st.Preview || len(st.Units) != 3 {
		t.Fatalf("status: %+v", st)
	}
	want := map[string]struct {
		order int
		pin   string
	}{"a": {0, "held by a peer for staging"}, "b": {1, ""}, "c": {0, "needed by a queued or running job"}}
	for _, u := range st.Units {
		if w := want[u.Rel]; u.RetireOrder != w.order || u.Pin != w.pin {
			t.Errorf("%s: order %d pin %q, want %d %q", u.Rel, u.RetireOrder, u.Pin, w.order, w.pin)
		}
	}
	if st.Units[0].Rel != "b" {
		t.Errorf("the first retired is listed first: %+v", st.Units)
	}
	// the step retires what the list says is first, and the list follows
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "b") || !f.exists(f.fast, "a") || !f.exists(f.fast, "c") {
		t.Error("the retire step did not follow the listed order")
	}
	if st = f.tier.status(f.ctx); len(st.Units) != 2 {
		t.Errorf("units after the move: %+v", st.Units)
	}
}
