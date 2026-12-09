package service_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// setToolStall gives one allowlisted tool its own stall_minutes and rebuilds the daemon.
func (e *env) setToolStall(tool string, minutes float64) {
	t := e.cfg.Policy.Tools[tool]
	t.StallMinutes = &minutes
	e.cfg.Policy.Tools[tool] = t
	e.build()
}

// A step taken over after a restart starts its stall clock at the takeover. Its progress
// file is older than the record, and the record's stall and progress times are from before
// the restart: neither counts. The step is flagged only once the limit has passed since the
// takeover, and then once.
func TestTakenOverStepIsNotFlaggedBeforeTheLimitFromTheTakeover(t *testing.T) {
	t.Parallel()
	e, clk, _ := stallEnv(t)
	old := clk.Now().Add(-30 * time.Minute)
	out := e.persistHeld("held", &domain.StepProgress{Done: 11, Total: 16, Base: 11, BaseAt: old, At: old, Moved: old}, &old)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	progress := filepath.Join(out, domain.ProgressFile)
	if err := os.WriteFile(progress, []byte(`{"done":11,"total":16}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(progress, old, old); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(out)
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over with its clock at the takeover", func() bool {
		s := e.job("held").Run.Steps[0]
		return s.Attached == 1 && s.Progress != nil && s.Progress.Moved.Equal(clk.Now())
	}, stop)
	if s := e.job("held").Run.Steps[0]; s.StalledSince != nil {
		t.Error("a stall flagged before the restart was kept across the takeover")
	}
	clk.Add(14 * time.Minute) // under the limit, measured from the takeover (30 minutes before it would be over)
	time.Sleep(400 * time.Millisecond)
	if e.job("held").Run.Steps[0].StalledSince != nil {
		t.Error("flagged 14 minutes after the takeover; the limit is 15")
	}
	clk.Add(2 * time.Minute)
	e.await("the step flagged once the limit has passed since the takeover", func() bool {
		return e.job("held").Run.Steps[0].StalledSince != nil
	}, stop)
	eq(t, "stalled posts", e.countNotes("nexus step stalled held/"+name), 1)
	eq(t, "resumed posts", e.countNotes("nexus step resumed progress held/"+name), 0)
	close(proc.done)
	e.await("the main job to finish", func() bool { return e.job("held").State == domain.JobDone }, stop)
	stop()
}

// tools.NAME.stall_minutes overrides limits.stall_minutes for the tool's steps: a step that
// is stuck for longer than the global 15 minutes, but within the tool's 60, is not flagged,
// and is flagged past 60.
func TestToolStallMinutesOverridesTheGlobalValue(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	e.setToolStall("fake", 60)
	e.add("slow", base, 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold)
	phase := 0
	var flaggedUnder bool
	e.run(func() bool {
		j := e.job("slow")
		if len(j.Run.Steps) == 0 {
			return false
		}
		switch {
		case phase == 0 && j.Run.Steps[0].Progress != nil && j.Run.Steps[0].Progress.Done == 0:
			clk.Add(16 * time.Minute)
			time.Sleep(400 * time.Millisecond)
			flaggedUnder = e.job("slow").Run.Steps[0].StalledSince != nil
			clk.Add(45 * time.Minute)
			phase = 1
		case phase == 1 && e.job("slow").Run.Steps[0].StalledSince != nil:
			_ = os.Remove(hold)
			phase = 2
		}
		return phase == 2 && e.queueEmpty()
	}, nil)
	if flaggedUnder {
		t.Error("flagged at 16 minutes with the tool's limit at 60")
	}
	eq(t, "state", e.job("slow").State, domain.JobDone)
	eq(t, "stalled posts", e.countNotes("nexus step stalled slow/"+e.job("slow").Run.Steps[0].Name), 1)
	e.assertBaseline()
}

// tools.NAME.stall_minutes 0 turns the check off for that tool, whatever limits.stall_minutes says.
func TestToolStallMinutesZeroDisablesTheCheck(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	e.setToolStall("fake", 0)
	e.add("quiet", base, 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold)
	phase := 0
	e.run(func() bool {
		j := e.job("quiet")
		if len(j.Run.Steps) == 0 {
			return false
		}
		if phase == 0 && j.Run.Steps[0].Progress != nil {
			clk.Add(time.Hour)
			time.Sleep(400 * time.Millisecond)
			_ = os.Remove(hold)
			phase = 1
		}
		return phase == 1 && e.queueEmpty()
	}, nil)
	eq(t, "state", e.job("quiet").State, domain.JobDone)
	eq(t, "stalled", e.job("quiet").Run.Steps[0].StalledSince == nil, true)
	eq(t, "stalled posts", e.countNotes("nexus step stalled quiet/"+e.job("quiet").Run.Steps[0].Name), 0)
}

// A taken-over step whose record has no change time (a zero time, and a zero stall start)
// starts its clock at the takeover. The stall and the resumed notice then report minutes
// bounded by the simulated time, never minutes from the zero time.Time, and no zero stall
// start is ever stored.
func TestTakeoverWithAZeroChangeTimeNeverComputesFromZero(t *testing.T) {
	t.Parallel()
	e, clk, _ := stallEnv(t)
	var zero time.Time
	out := e.persistHeld("zero", &domain.StepProgress{Done: 11, Total: 16}, &zero)
	name := filepath.Base(out)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	progress := filepath.Join(out, domain.ProgressFile)
	if err := os.WriteFile(progress, []byte(`{"done":11,"total":16}`), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over", func() bool {
		s := e.job("zero").Run.Steps[0]
		return s.Attached == 1 && s.Progress != nil && !s.Progress.Moved.IsZero()
	}, stop)
	clk.Add(16 * time.Minute)
	e.await("the stall to be flagged", func() bool {
		s := e.job("zero").Run.Steps[0]
		return s.StalledSince != nil
	}, stop)
	if s := e.job("zero").Run.Steps[0]; s.StalledSince.IsZero() {
		t.Fatal("stalled_since is the zero time")
	}
	clk.Add(3 * time.Minute)
	// progress moves: the tool reports a new done, as a tool writes its progress file
	if err := os.WriteFile(progress, []byte(`{"done":12,"total":16}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.await("the resumed notice", func() bool { return e.noteTitled("nexus step resumed progress zero/"+name) != nil }, stop)
	e.await("the step to move on", func() bool { return e.job("zero").Run.Steps[0].StalledSince == nil }, stop)
	stalled := e.noteTitled("nexus step stalled zero/" + name)
	resumed := e.noteTitled("nexus step resumed progress zero/" + name)
	if stalled == nil || resumed == nil {
		t.Fatalf("notices: stalled %v resumed %v", stalled != nil, resumed != nil)
	}
	since := fmt.Sprint(stalled.Body["minutes_since_change"])
	if since == "0" || since > "19" || len(since) > 2 {
		t.Errorf("minutes_since_change = %s, want about 16 of simulated time", since)
	}
	if got := fmt.Sprint(resumed.Body["stalled_minutes"]); len(got) > 3 {
		t.Errorf("stalled_minutes = %s: computed from a zero time", got)
	}
	close(proc.done)
	e.await("the main job to finish", func() bool { return e.job("zero").State == domain.JobDone }, stop)
	stop()
}

// A taken-over step whose progress file has a modification time ahead of the daemon's clock
// starts its clock at the takeover, not in the future: Moved is no later than now, and the
// stall still fires once the limit has passed.
// (The clock is the takeover itself, so the file's modification time is never read here.)
func TestTakeoverWithAFutureProgressTimeStillStalls(t *testing.T) {
	t.Parallel()
	e, clk, _ := stallEnv(t)
	old := clk.Now().Add(-30 * time.Minute)
	out := e.persistHeld("future", &domain.StepProgress{Done: 11, Total: 16, Base: 11, BaseAt: old, At: old, Moved: old}, &old)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	progress := filepath.Join(out, domain.ProgressFile)
	if err := os.WriteFile(progress, []byte(`{"done":11,"total":16}`), 0o600); err != nil {
		t.Fatal(err)
	}
	future := clk.Now().Add(time.Hour)
	if err := os.Chtimes(progress, future, future); err != nil {
		t.Fatal(err)
	}
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over", func() bool {
		s := e.job("future").Run.Steps[0]
		return s.Attached == 1 && s.Progress != nil
	}, stop)
	if m := e.job("future").Run.Steps[0].Progress.Moved; m.After(clk.Now()) {
		t.Fatalf("moved %v is after now %v", m, clk.Now())
	}
	clk.Add(16 * time.Minute)
	e.await("the step flagged once the limit has passed", func() bool {
		return e.job("future").Run.Steps[0].StalledSince != nil
	}, stop)
	close(proc.done)
	e.await("the main job to finish", func() bool { return e.job("future").State == domain.JobDone }, stop)
	stop()
}
