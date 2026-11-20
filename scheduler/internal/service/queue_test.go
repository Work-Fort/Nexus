package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
	"nexus/internal/infra/sqlite"
	"nexus/internal/service"
)

func (e *env) order() string {
	e.t.Helper()
	entries, err := e.svc.Order(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, q := range entries {
		id := q.ID
		if q.RestartBefore {
			id = "R:" + id
		}
		out = append(out, id)
	}
	return strings.Join(out, " ")
}

func (e *env) ranOrder() string {
	b, _ := os.ReadFile(e.marker)
	return strings.Join(strings.Fields(string(b)), " ")
}

// reopen closes the store and builds the service again over a fresh connection, as a
// restart of the daemon does.
func (e *env) reopen() {
	e.t.Helper()
	_ = e.store.Close()
	store, err := sqlite.Open(filepath.Join(e.dir, "nexus.db"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.store = store
	e.build()
}

func TestMoveWithinALevelSurvivesARestart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c", "d"} {
		e.add(id, base, 5)
		time.Sleep(2 * time.Millisecond)
	}
	e.add("hi", base, 9)
	eq(t, "order as submitted", e.order(), "hi a b c d")

	move := func(id, to, ref string) {
		t.Helper()
		if _, err := e.svc.Move(ctx, id, to, ref); err != nil {
			t.Fatalf("move %s %s %s: %v", id, to, ref, err)
		}
	}
	move("d", domain.MoveTop, "")
	eq(t, "d to the top of its level", e.order(), "hi d a b c")
	move("a", domain.MoveAfter, "c")
	eq(t, "a after c", e.order(), "hi d b c a")
	move("c", domain.MoveBefore, "d")
	eq(t, "c before d", e.order(), "hi c d b a")
	move("c", domain.MoveBottom, "")
	eq(t, "c to the bottom", e.order(), "hi d b a c")

	if _, err := e.svc.Move(ctx, "a", domain.MoveBefore, "hi"); err == nil {
		t.Error("a move across priority levels was accepted")
	} else if _, ok := service.IsValidation(err); !ok {
		t.Errorf("move across levels: %v", err)
	}
	if _, err := e.svc.Move(ctx, "a", "sideways", ""); err == nil {
		t.Error("an unknown target was accepted")
	}
	if _, err := e.svc.Move(ctx, "nobody", domain.MoveTop, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("move of an unknown job: %v", err)
	}
	eq(t, "refused moves change nothing", e.order(), "hi d b a c")

	e.reopen() // the daemon restarts: the order was stored, not remembered
	eq(t, "order after a restart", e.order(), "hi d b a c")
	e.add("late", base, 5)
	eq(t, "a later job goes after the moved ones", e.order(), "hi d b a c late")
	if _, err := e.svc.Reprioritize(ctx, "b", 9); err != nil {
		t.Fatal(err)
	}
	eq(t, "reprioritize changes the level; b was submitted before hi", e.order(), "b hi d a c late")

	e.runAll()
	eq(t, "run order", e.ranOrder(), "b hi d a c late")
	if _, err := e.svc.Move(ctx, "a", domain.MoveTop, ""); !errors.Is(err, domain.ErrNotPending) {
		t.Errorf("move of a finished job: %v", err)
	}
	e.assertBaseline()
}

// A move outranks the installed configuration; priority outranks both.
func TestOrderMarksRestartsAndMovesOutrankBatching(t *testing.T) {
	e := newEnv(t)
	e.add("a1", ram16, 9)
	e.add("b", ram8, 5)
	time.Sleep(2 * time.Millisecond)
	e.add("a2", ram16, 5)
	time.Sleep(2 * time.Millisecond)
	e.add("a3", ram16, 5)
	// a1 installs A; among the 5s the matching a2 and a3 go first, then b needs a restart
	eq(t, "order", e.order(), "R:a1 a2 a3 R:b")
	if _, err := e.svc.Move(context.Background(), "b", domain.MoveBefore, "a3"); err != nil {
		t.Fatal(err)
	}
	eq(t, "order after the move", e.order(), "R:a1 a2 R:b R:a3")
	e.runAll()
	eq(t, "run order", e.ranOrder(), "a1 a2 b a3")
	a, b := e.variantSHA(ram16), e.variantSHA(ram8)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{a, b, a, e.baseSHA}, " "))
}

func TestRequeueMakesANewAttempt(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.add("x", base, 4, "--exit", "3")
	e.add("fine", base, 3)
	if _, err := e.svc.Requeue(ctx, "x"); !errors.Is(err, domain.ErrNotRequeueable) {
		t.Errorf("requeue of a pending job: %v", err)
	}
	e.runAll()
	eq(t, "x state", e.job("x").State, domain.JobFailed)
	if _, err := e.svc.Requeue(ctx, "fine"); !errors.Is(err, domain.ErrNotRequeueable) {
		t.Errorf("requeue of a done job: %v", err)
	}
	r2, err := e.svc.Requeue(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "id", r2.ID, "x.r2")
	eq(t, "attempt", r2.Attempt, 2)
	eq(t, "retry of", r2.RetryOf, "x")
	eq(t, "priority", r2.Priority, 4)
	eq(t, "state", e.job("x.r2").State, domain.JobPending)
	eq(t, "the first attempt is kept", e.job("x").State, domain.JobFailed)
	eq(t, "the first attempt's number", e.job("x").Attempt, 1)
	if _, err := e.svc.Cancel(ctx, "x.r2"); err != nil {
		t.Fatal(err)
	}
	r3, err := e.svc.Requeue(ctx, "x.r2") // a retry of a retry counts from the first job
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "id", r3.ID, "x.r3")
	eq(t, "attempt", r3.Attempt, 3)
	eq(t, "retry of", r3.RetryOf, "x")
	e.runAll()
	eq(t, "x.r3 ran with the same document", outcomes(e.job("x.r3")), "failed")
	if _, err := e.svc.Requeue(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("requeue of an unknown job: %v", err)
	}
}

func TestDryRunSaysWhereTheJobWouldLand(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.add("p9", ram16, 9)
	e.add("p5", base, 5)
	e.add("p1", base, 1)
	d, err := e.svc.DryRun(ctx, []byte(e.doc("new", ram8, 5, "fake")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "index", d.Index, 3)
	eq(t, "pending", d.Pending, 3)
	eq(t, "after", d.After, "p5")
	eq(t, "before", d.Before, "p1")
	eq(t, "restart", d.RestartBefore, true)
	eq(t, "id taken", d.IDTaken, false)
	if d.Render == nil || d.Render.SHA256 != e.variantSHA(ram8) || !strings.Contains(d.Render.Diff, "--cache-ram-bytes") {
		t.Errorf("render: %+v", d.Render)
	}
	top, err := e.svc.DryRun(ctx, []byte(e.doc("p5", ram16, 50, "fake")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "index", top.Index, 1)
	eq(t, "before", top.Before, "p9")
	eq(t, "id taken", top.IDTaken, true)
	if _, err := e.svc.DryRun(ctx, []byte(`{"owner":"x","server":"baseline","steps":[{"tool":"rm","args":[]}]}`)); err == nil {
		t.Error("a dry run accepted a tool that is not allowlisted")
	}
	if _, _, err := e.store.ListJobs(ctx, domain.JobFilter{}); err != nil {
		t.Fatal(err)
	}
	counts, _ := e.store.CountJobs(ctx)
	eq(t, "nothing was stored", counts[domain.JobPending], 3)
	eq(t, "unit untouched", e.unitSHA(), e.baseSHA)
}

func TestWaitForChange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	first := e.svc.WaitChange(ctx, 0, 10*time.Second)
	if !first.Changed || first.Seq == 0 {
		t.Fatalf("since 0 must answer at once: %+v", first)
	}
	start := time.Now()
	idle := e.svc.WaitChange(ctx, first.Seq, 150*time.Millisecond)
	if idle.Changed || idle.Seq != first.Seq || time.Since(start) < 140*time.Millisecond {
		t.Errorf("nothing changed, yet: %+v after %v", idle, time.Since(start))
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = e.svc.Submit(ctx, []byte(e.doc("w1", base, 0, "fake")))
	}()
	start = time.Now()
	got := e.svc.WaitChange(ctx, first.Seq, 20*time.Second)
	if !got.Changed || got.Seq == first.Seq || time.Since(start) > 5*time.Second {
		t.Errorf("a submit must end the wait: %+v after %v", got, time.Since(start))
	}
	q, err := e.svc.Queue(ctx)
	if err != nil || q.Seq != got.Seq {
		t.Errorf("queue seq %d, want %d (%v)", q.Seq, got.Seq, err)
	}
	for _, c := range []struct {
		name string
		do   func() error
	}{
		{"pause", func() error { return e.svc.Pause(ctx) }},
		{"resume", func() error { return e.svc.Resume(ctx) }},
		{"reprioritize", func() error { _, err := e.svc.Reprioritize(ctx, "w1", 3); return err }},
		{"move", func() error { _, err := e.svc.Move(ctx, "w1", domain.MoveTop, ""); return err }},
		{"cancel", func() error { _, err := e.svc.Cancel(ctx, "w1"); return err }},
		{"requeue", func() error { _, err := e.svc.Requeue(ctx, "w1"); return err }},
	} {
		before := e.svc.WaitChange(ctx, 0, 0).Seq
		if err := c.do(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if after := e.svc.WaitChange(ctx, before, 0); !after.Changed {
			t.Errorf("%s did not count as a change", c.name)
		}
	}
	stale := e.svc.WaitChange(ctx, first.Seq+1_000_000, 10*time.Second) // a counter from another run of the daemon
	if !stale.Changed {
		t.Error("an unknown counter value must answer at once")
	}
}

// What the page shows about the server and the listen address comes from the queue state.
func TestQueueStateForThePage(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	q, err := e.svc.Queue(ctx)
	if err != nil || q.OpenListen {
		t.Fatalf("a loopback daemon must not be flagged as open: %+v %v", q, err)
	}
	e.cfg.OpenListen = true // as the daemon sets it when listen is not loopback
	e.build()
	e.add("v1", `{"image_tag":"0.35.0","flags":{"--cache-ram-bytes":"8589934592"}}`, 5, "--spans", "200", "--sleep", "1")
	e.add("next", base, 1)
	e.run(e.queueEmpty, func() {
		q, err := e.svc.Queue(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		eq(t, "open listen", q.OpenListen, true)
		eq(t, "installed", q.Installed, "variant")
		eq(t, "installed job", q.InstalledJob, "v1")
		eq(t, "installed image", q.InstalledImage, "0.35.0")
		if q.InstalledSpec == nil || q.InstalledSpec.Flags["--cache-ram-bytes"].Value != "8589934592" {
			t.Errorf("installed server: %+v", q.InstalledSpec)
		}
		eq(t, "current job", q.CurrentJob, "v1")
		if q.MemAvailableGiB == nil || q.MinMemAvailableGiB != 6 {
			t.Errorf("guard reading: %v, floor %v", q.MemAvailableGiB, q.MinMemAvailableGiB)
		}
		eq(t, "next needs a restart", e.order(), "R:next")
		r, err := e.svc.RenderJob(ctx, "v1")
		if err != nil || !strings.Contains(r.Diff, "0.35.0") || r.SHA256 == e.baseSHA {
			t.Errorf("render of a stored job: %v", err)
		}
		if _, err := e.svc.Cancel(ctx, "v1"); err != nil {
			t.Error(err)
		}
	})
	q, _ = e.svc.Queue(ctx)
	eq(t, "installed afterwards", q.Installed, "baseline")
	eq(t, "baseline image", q.InstalledImage, "0.34.0")
	if _, err := e.svc.RenderJob(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("render of an unknown job: %v", err)
	}
}

func TestStopWaitingEndsWaits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seq := e.svc.WaitChange(ctx, 0, 0).Seq
	done := make(chan service.ChangeResult, 2)
	for range 2 {
		go func() { done <- e.svc.WaitChange(ctx, seq, 30*time.Second) }()
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	e.svc.StopWaiting()
	e.svc.StopWaiting() // twice is fine
	for range 2 {
		select {
		case got := <-done:
			if got.Changed || got.Seq != seq {
				t.Errorf("an ended wait reports no change: %+v", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("StopWaiting did not end a wait")
		}
	}
	// a wait that starts afterwards returns at once
	if got := e.svc.WaitChange(ctx, seq, 30*time.Second); got.Changed || time.Since(start) > 2*time.Second {
		t.Errorf("a wait after StopWaiting: %+v after %v", got, time.Since(start))
	}
}
