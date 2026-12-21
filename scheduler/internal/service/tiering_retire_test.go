package service

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The unit that closes the gap alone goes first, the least recently used of those; plain LRU
// order when none does.
func TestPickUnitClosesTheGap(t *testing.T) {
	t.Parallel()
	cands := []domain.TierUnit{{Rel: "huge", Bytes: 266}, {Rel: "small", Bytes: 5}, {Rel: "fits", Bytes: 20}, {Rel: "fits2", Bytes: 30}}
	if u, _ := pickUnit(cands, nil, 15); u.Rel != "huge" {
		t.Errorf("gap 15: %s (huge is least recently used and closes it)", u.Rel)
	}
	if u, _ := pickUnit(cands, map[string]bool{"huge": true}, 15); u.Rel != "fits" {
		t.Errorf("gap 15 without huge: %s", u.Rel)
	}
	if u, _ := pickUnit(cands, map[string]bool{"huge": true}, 100); u.Rel != "small" {
		t.Errorf("gap 100: %s (none closes it: plain LRU order)", u.Rel)
	}
	if _, ok := pickUnit(cands, map[string]bool{"huge": true, "small": true, "fits": true, "fits2": true}, 1); ok {
		t.Error("all tried: nothing should be picked")
	}
}

// After a skipped candidate the retire takes the least recently used unit that closes the gap
// alone, not the next in plain LRU order (a small one that would not close it).
func TestTierRetirePrefersTheUnitThatClosesTheGap(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, stepWant+30+10+40+300-30) // 30 bytes short of the floor
	f.put(f.fast, "differs/w.bin", 30)
	f.put(f.fast, "small/w.bin", 10)
	f.put(f.fast, "fits/w.bin", 40)
	f.put(f.fast, "big/w.bin", 300)
	f.setAge(f.fast, "differs", 8*time.Hour)
	f.setAge(f.fast, "small", 7*time.Hour)
	f.setAge(f.fast, "fits", 6*time.Hour)
	f.setAge(f.fast, "big", 5*time.Hour)
	f.put(f.cold, "differs/w.bin", 31) // cold storage has a different copy: skipped
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "fits") || !f.exists(f.fast, "small/w.bin") || !f.exists(f.fast, "big/w.bin") || !f.exists(f.fast, "differs/w.bin") {
		t.Errorf("on fast: fits %v (must go), small %v, big %v, differs %v", f.exists(f.fast, "fits"), f.exists(f.fast, "small/w.bin"), f.exists(f.fast, "big/w.bin"), f.exists(f.fast, "differs/w.bin"))
	}
}

// A stage whose models are all on the fast disk returns while a retire of another unit is
// still copying, and so does stamping a job's models.
func TestTierStageOfResidentModelIsNotBlockedByARetire(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.flag("hold.copy")
	runner := f.job(domain.JobRunning, "z")
	done := make(chan string, 1)
	go func() {
		code, detail := f.tier.guard(f.ctx, runner, stepDisk)
		done <- code + " " + detail
	}()
	waitFor(t, "the retire to copy", func() bool { return f.exists(f.cold, "a/w.bin"+domain.TierSuffixTmp) })
	// the retire shows that it copies, and how much
	if j, _ := f.store.GetJob(f.ctx, runner.ID); j.Run.Staging == nil || j.Run.Staging.Step != domain.StepCopying || j.Run.Staging.Total != 40 {
		t.Errorf("staging while copying: %+v", j.Run.Staging)
	}
	staged := make(chan error, 1)
	main := f.job(domain.JobInstalling, "c")
	go func() {
		f.tier.stamp(f.ctx, main)
		staged <- f.tier.stage(f.ctx, main)
	}()
	select {
	case err := <-staged:
		if err != nil {
			t.Errorf("stage: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stage of a model on the fast disk waited for the retire")
	}
	if err := removeFlag(f, "hold.copy"); err != nil {
		t.Fatal(err)
	}
	if got := <-done; strings.TrimSpace(got) != "" {
		t.Errorf("guard: %s", got)
	}
	if !f.exists(f.fast, "c/w.bin") || f.exists(f.fast, "a") {
		t.Errorf("c on fast %v, a on fast %v", f.exists(f.fast, "c/w.bin"), f.exists(f.fast, "a"))
	}
}

// A check that reads nothing for the stall time is stopped: its temporary copy is dropped, the
// original stays, the move is skipped with the reason, and the next unit is tried.
func TestTierStalledCheckDropsTheCopyAndMovesOn(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.setAge(f.fast, "b", 4*time.Hour)
	var tick atomic.Int64
	base := f.now
	f.tier.clock = func() time.Time { return base.Add(time.Duration(tick.Add(1)) * time.Second) }
	f.tier.poll = time.Millisecond
	f.tier.plan.Stall = 20 * time.Second
	f.flag("hold.sums")
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "c"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "a (") || !strings.Contains(detail, "b (") || !strings.Contains(detail, errCheckStalled.Error()) {
		t.Errorf("guard: %s %q", code, detail)
	}
	for _, m := range []string{"a", "b"} {
		if !f.exists(f.fast, m+"/w.bin") || f.exists(f.cold, m+"/w.bin"+domain.TierSuffixTmp) || f.exists(f.cold, m+"/w.bin") {
			t.Errorf("%s: fast %v, cold tmp %v, cold %v", m, f.exists(f.fast, m+"/w.bin"), f.exists(f.cold, m+"/w.bin"+domain.TierSuffixTmp), f.exists(f.cold, m+"/w.bin"))
		}
	}
}

// When something else frees the space while a unit is copied, the copy is stopped, its
// temporary files are dropped, the unit stays and the retire ends satisfied.
func TestTierTargetMetMidCopyStopsTheCopy(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.tier.poll = time.Millisecond
	f.flag("hold.copy") // the copy never ends by itself
	job := f.job(domain.JobRunning, "z")
	done := make(chan [2]string, 1)
	go func() {
		code, detail := f.tier.guard(f.ctx, job, stepDisk)
		done <- [2]string{code, detail}
	}()
	waitFor(t, "the retire to copy", func() bool { return f.exists(f.cold, "a/w.bin"+domain.TierSuffixTmp) })
	if err := removeFile(f.fast, "b/w.bin"); err != nil { // something else frees 40 bytes
		t.Fatal(err)
	}
	var got [2]string
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the copy was not stopped when the target was met")
	}
	if got[0] != "" {
		t.Errorf("guard: %s %s", got[0], got[1])
	}
	if !f.exists(f.fast, "a/w.bin") || f.exists(f.cold, "a/w.bin"+domain.TierSuffixTmp) || f.exists(f.cold, "a/w.bin") {
		t.Errorf("a on fast %v, cold tmp %v, cold %v", f.exists(f.fast, "a/w.bin"), f.exists(f.cold, "a/w.bin"+domain.TierSuffixTmp), f.exists(f.cold, "a/w.bin"))
	}
	j, _ := f.store.GetJob(f.ctx, job.ID)
	if len(j.Run.Moves) != 1 || !strings.Contains(j.Run.Moves[0].Skipped, "free-space target") {
		t.Errorf("moves: %+v", j.Run.Moves)
	}
}

// A retire shows the check of its copy as its own phase, with the bytes the check covers.
func TestTierRetireShowsTheCheck(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.flag("hold.sums")
	job := f.job(domain.JobRunning, "z")
	done := make(chan string, 1)
	go func() {
		code, _ := f.tier.guard(f.ctx, job, stepDisk)
		done <- code
	}()
	waitFor(t, "the check", func() bool {
		j, _ := f.store.GetJob(f.ctx, job.ID)
		return j.Run.Staging != nil && j.Run.Staging.Step == domain.StepVerifying
	})
	if j, _ := f.store.GetJob(f.ctx, job.ID); j.Run.Staging.Total != 40 {
		t.Errorf("staging while checking: %+v", j.Run.Staging)
	}
	if err := removeFlag(f, "hold.sums"); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != "" {
		t.Errorf("guard: %s", code)
	}
}

func removeFlag(f *tierFix, name string) error { return removeFile(f.fakeDir, name) }

func removeFile(root, rel string) error { return os.Remove(filepath.Join(root, rel)) }
