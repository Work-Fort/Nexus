package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// stallClock is the clock of the stall check in these tests: it moves only when a test moves it.
type stallClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stallClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stallClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// stallEnv is a scratch queue with the stall check on (15 minutes) and a clock of its own.
// hold is a file: while it exists the fake tool reports nothing new and waits.
func stallEnv(t *testing.T) (*env, *stallClock, string) {
	t.Helper()
	e := newEnv(t)
	clk := &stallClock{t: time.Now()}
	e.cfg.Policy.StallMinutes = 15
	e.cfg.Now = clk.Now
	e.build()
	hold := filepath.Join(e.dir, "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return e, clk, hold
}

// noteTitled returns the first posted notification with the title, or nil.
func (e *env) noteTitled(title string) *domain.Notification {
	for _, n := range e.note.all() {
		if n.Title == title {
			n := n
			return &n
		}
	}
	return nil
}

// countNotes returns how many notifications have the title.
func (e *env) countNotes(title string) int {
	n := 0
	for _, x := range e.note.all() {
		if x.Title == title {
			n++
		}
	}
	return n
}

// A step whose progress stops moving is flagged once (one message, the job's step shown as
// stalled), and when progress moves again the flag is cleared with one more message.
func TestStallFlaggedThenResumed(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	e.add("stuck", base, 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold)
	phase := 0
	e.run(func() bool {
		j := e.job("stuck")
		if len(j.Run.Steps) == 0 {
			return false
		}
		s := j.Run.Steps[0]
		switch phase {
		case 0: // the tool has said where it is; the clock moves past the limit
			if s.Progress != nil && s.Progress.Done == 0 {
				clk.Add(16 * time.Minute)
				phase = 1
			}
		case 1: // flagged: the tool is let go
			if s.StalledSince != nil {
				_ = os.Remove(hold)
				phase = 2
			}
		}
		return phase == 2 && s.StalledSince == nil && s.Progress != nil && s.Progress.Done >= 1 && e.queueEmpty()
	}, nil)

	j := e.job("stuck")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
	name := j.Run.Steps[0].Name
	eq(t, "stalled posts", e.countNotes("nexus step stalled stuck/"+name), 1)
	eq(t, "resumed posts", e.countNotes("nexus step resumed progress stuck/"+name), 1)
	st := e.noteTitled("nexus step stalled stuck/" + name)
	if st == nil || st.Priority != 4 {
		t.Fatalf("stalled message: %+v", st)
	}
	eq(t, "stalled job", fmt.Sprint(st.Body["job"]), "stuck")
	eq(t, "stalled step", fmt.Sprint(st.Body["step"]), name)
	eq(t, "stalled done", fmt.Sprint(st.Body["done"]), "0")
	eq(t, "stalled total", fmt.Sprint(st.Body["total"]), "2")
	eq(t, "stalled minutes", fmt.Sprint(st.Body["minutes_since_change"]), "16")
	eq(t, "stalled lane", fmt.Sprint(st.Body["lane"]), "main")
	re := e.noteTitled("nexus step resumed progress stuck/" + name)
	if re == nil {
		t.Fatal("no resumed message")
	}
	eq(t, "resumed minutes", fmt.Sprint(re.Body["stalled_minutes"]), "16")
	e.assertBaseline()
}

// limits.stall_minutes 0 turns the check off: a stuck step is not flagged.
func TestStallCheckOff(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	e.cfg.Policy.StallMinutes = 0
	e.build()
	e.add("off", base, 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold)
	phase := 0
	e.run(func() bool {
		j := e.job("off")
		if len(j.Run.Steps) == 0 {
			return false
		}
		if phase == 0 && j.Run.Steps[0].Progress != nil {
			clk.Add(time.Hour)
			time.Sleep(400 * time.Millisecond) // several guard polls with the clock past the limit
			_ = os.Remove(hold)
			phase = 1
		}
		return phase == 1 && e.queueEmpty()
	}, nil)
	eq(t, "state", e.job("off").State, domain.JobDone)
	for _, title := range e.note.titles() {
		if strings.Contains(title, "stalled") || strings.Contains(title, "resumed") {
			t.Errorf("the check is off, yet posted %q", title)
		}
	}
}

// A step whose tool reports nothing is never checked, however long it runs.
func TestNoStallWithoutProgress(t *testing.T) {
	t.Parallel()
	e, clk, _ := stallEnv(t)
	clk.Add(time.Hour)
	e.add("silent", base, 0, "--spans", "3", "--sleep", "0.05")
	e.runAll()
	eq(t, "state", e.job("silent").State, domain.JobDone)
	if e.job("silent").Run.Steps[0].StalledSince != nil {
		t.Error("a step without progress was flagged")
	}
	for _, title := range e.note.titles() {
		if strings.Contains(title, "stalled") {
			t.Errorf("posted %q for a tool that reports nothing", title)
		}
	}
}

// stall_fail_min: a flagged step is stopped the way a timeout stops it, with outcome stalled.
func TestStalledStepIsStopped(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	doc := strings.Replace(e.doc("stop", base, 0, "fake", "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold), `"args":`, `"stall_fail_min":2,"args":`, 1)
	e.submit(doc)
	e.run(func() bool {
		j := e.job("stop")
		if len(j.Run.Steps) == 0 {
			return false
		}
		if j.Run.Steps[0].Progress != nil && j.Run.Steps[0].Progress.Done == 0 {
			clk.Add(16 * time.Minute)
		}
		return e.queueEmpty()
	}, nil)
	_ = os.Remove(hold)
	j := e.job("stop")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, "stalled")
	eq(t, "outcomes", outcomes(j), domain.OutcomeStalled)
	if j.Run.Steps[0].StalledSince == nil || j.Run.Steps[0].Exit != nil {
		t.Errorf("record: %+v", j.Run.Steps[0])
	}
	eq(t, "stalled posts", e.countNotes("nexus step stalled stop/"+j.Run.Steps[0].Name), 1)
	e.assertBaseline()
}

// A background job's stall shows in the queue state, with its own progress, and the
// background jobs waiting for a slot are listed in run order.
func TestBackgroundStallInTheQueueState(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	ctx := context.Background()
	e.submit(e.bg("bstuck", 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold))
	e.submit(e.bg("bnext", 0, "--spans", "1"))
	phase := 0
	var seenWaiting bool
	e.run(func() bool {
		j := e.job("bstuck")
		if len(j.Run.Steps) == 0 {
			return false
		}
		if phase == 0 && j.Run.Steps[0].Progress != nil && j.Run.Steps[0].Progress.Done == 0 {
			clk.Add(16 * time.Minute)
			phase = 1
		}
		if phase == 1 {
			q, err := e.svc.Queue(ctx)
			if err == nil && len(q.Background) == 1 && q.Background[0].Progress != nil && q.Background[0].Progress.StalledSince != nil {
				seenWaiting = len(q.BackgroundWaiting) == 1 && q.BackgroundWaiting[0].ID == "bnext" && q.BackgroundWaiting[0].Index == 1
				_ = os.Remove(hold)
				phase = 2
			}
		}
		return phase == 2 && e.queueEmpty()
	}, nil)
	if !seenWaiting {
		t.Error("the queue state did not show the stalled background job and the one waiting for its slot")
	}
	name := e.job("bstuck").Run.Steps[0].Name
	eq(t, "lane", e.job("bstuck").Spec.LaneName(), domain.LaneBackground)
	eq(t, "stalled posts", e.countNotes("nexus step stalled bstuck/"+name), 1)
	eq(t, "resumed posts", e.countNotes("nexus step resumed progress bstuck/"+name), 1)
	st := e.noteTitled("nexus step stalled bstuck/" + name)
	if st == nil {
		t.Fatal("no stalled message for the background job")
	}
	eq(t, "background lane in the message", fmt.Sprint(st.Body["lane"]), "background")
	eq(t, "job done", e.job("bstuck").State, domain.JobDone)
}

// limits.stall_minutes may be fractional: 0.5 flags a step quiet for 30 seconds. Progress that
// moves 20 seconds after the flag ends a 50-second stall, which the resumed message reports as
// 1 minute (the nearest minute, never 0 for a stall that had a length).
func TestFractionalStallResumedReportsAtLeastOneMinute(t *testing.T) {
	t.Parallel()
	e, clk, hold := stallEnv(t)
	e.cfg.Policy.StallMinutes = 0.5
	e.build()
	e.add("short", base, 0, "--spans", "2", "--sleep", "0.01", "--progress", "yes", "--hold", hold)
	phase := 0
	e.run(func() bool {
		j := e.job("short")
		if len(j.Run.Steps) == 0 {
			return false
		}
		s := j.Run.Steps[0]
		switch phase {
		case 0: // the tool has said where it is; the clock moves to the limit
			if s.Progress != nil && s.Progress.Done == 0 {
				clk.Add(30 * time.Second)
				phase = 1
			}
		case 1: // flagged: 20 seconds later the tool is let go and progress moves
			if s.StalledSince != nil {
				clk.Add(20 * time.Second)
				_ = os.Remove(hold)
				phase = 2
			}
		}
		return phase == 2 && s.StalledSince == nil && s.Progress != nil && s.Progress.Done >= 1 && e.queueEmpty()
	}, nil)

	j := e.job("short")
	eq(t, "state", j.State, domain.JobDone)
	name := j.Run.Steps[0].Name
	eq(t, "stalled posts", e.countNotes("nexus step stalled short/"+name), 1)
	re := e.noteTitled("nexus step resumed progress short/" + name)
	if re == nil {
		t.Fatal("no resumed message")
	}
	eq(t, "resumed minutes", fmt.Sprint(re.Body["stalled_minutes"]), "1")
	st := e.noteTitled("nexus step stalled short/" + name)
	if st == nil {
		t.Fatal("no stalled message")
	}
	eq(t, "stalled minutes under a minute", fmt.Sprint(st.Body["minutes_since_change"]), "1")
	e.assertBaseline()
}
