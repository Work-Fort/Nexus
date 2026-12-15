package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	submitted := make(chan struct{})
	go func() {
		defer close(submitted)
		time.Sleep(100 * time.Millisecond) // lets the wait below begin; the test holds either way
		_, _ = e.svc.Submit(ctx, []byte(e.doc("w1", base, 0, "fake")))
	}()
	got := e.svc.WaitChange(ctx, first.Seq, 20*time.Second)
	if !got.Changed || got.Seq == first.Seq {
		t.Errorf("a submit must end the wait: %+v", got)
	}
	// A submit writes more than once and the wait ends at the first write: what follows needs
	// the submit finished, and the queue's counter is the counter once it is.
	<-submitted
	want := e.svc.WaitChange(ctx, 0, 0).Seq
	q, err := e.svc.Queue(ctx)
	if err != nil || q.Seq != want {
		t.Errorf("queue seq %d, want %d (%v)", q.Seq, want, err)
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
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.MachineName = "strix-1"
	e.cfg.MachineLabels = map[string]string{"role": "head"}
	e.build()
	e.add("v1", `{"image_tag":"0.35.0","flags":{"--cache-ram-bytes":"8589934592"}}`, 5, "--spans", "200", "--sleep", "1")
	e.add("next", base, 1)
	e.run(e.queueEmpty, func() {
		// the step has a process before its first guard poll: wait for that reading
		q, err := e.svc.Queue(ctx)
		for end := time.Now().Add(5 * time.Second); err == nil && q.MemAvailableGiB == nil && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
			q, err = e.svc.Queue(ctx)
		}
		if err != nil {
			t.Error(err)
			return
		}
		eq(t, "machine name", q.Machine, "strix-1")
		eq(t, "machine labels", q.Labels["role"], "head")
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
	q, _ := e.svc.Queue(ctx)
	eq(t, "installed afterwards", q.Installed, "baseline")
	eq(t, "baseline image", q.InstalledImage, "0.34.0")
	if _, err := e.svc.RenderJob(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("render of an unknown job: %v", err)
	}
}

func TestStopWaitingEndsWaits(t *testing.T) {
	t.Parallel()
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

// The status says what is really in the unit file: the baseline, a variant this daemon
// installed, or something someone else put there.
func TestInstalledStates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.UnitCheck = 10 * time.Millisecond
	e.build()
	ctx := context.Background()
	queue := func() *domain.QueueState {
		t.Helper()
		time.Sleep(20 * time.Millisecond) // longer than the check interval
		q, err := queueRead(ctx, e.svc)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	q := queue()
	if q.Installed != "baseline" || q.InstalledSHA != "" || q.InstalledSeen != nil {
		t.Errorf("at the start: %+v", q)
	}

	// a variant this daemon installed, seen while its job runs
	e.add("v1", ram16, 0, "--spans", "40", "--sleep", "0.05")
	var during *domain.QueueState
	e.run(e.queueEmpty, func() { during = queue() })
	if during == nil || during.Installed != "variant" || during.InstalledJob != "v1" || during.InstalledSHA != "" {
		t.Errorf("while v1 runs: %+v", during)
	}
	if q = queue(); q.Installed != "baseline" {
		t.Errorf("after v1: installed = %q", q.Installed)
	}

	// someone else changes the unit while the queue is paused and a job waits
	if err := e.svc.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	e.add("p1", ram16, 0)
	baseline, _ := testkit.Baseline(t)
	foreign := strings.Replace(baseline, "--sessions 4", "--sessions 2", 1)
	e.write("gufo.container", foreign)
	posts, restarts := len(e.note.all()), len(e.restarts())
	q = queue()
	sha := domain.SHA256Text(foreign)
	if q.Installed != "foreign" || q.InstalledSHA != sha[:12] || q.InstalledSeen == nil || q.InstalledJob != "" || q.InstalledImage != "" {
		t.Fatalf("a unit changed by someone else: %+v", q)
	}
	first := *q.InstalledSeen

	// the runner goes round its loop many times: it only looks
	start := time.Now()
	e.run(func() bool { return time.Since(start) > 500*time.Millisecond }, nil)
	eq(t, "not halted", e.halted(), "")
	eq(t, "unit untouched", e.read("gufo.container"), foreign)
	eq(t, "nothing posted", len(e.note.all()), posts)
	eq(t, "no restart", len(e.restarts()), restarts)
	eq(t, "the job still waits", e.job("p1").State, domain.JobPending)
	if q = queue(); q.Installed != "foreign" || !q.InstalledSeen.Equal(first) {
		t.Errorf("still foreign, first seen unchanged: %+v", q)
	}

	// the unit is put back: the status follows
	e.write("gufo.container", baseline)
	if q = queue(); q.Installed != "baseline" || q.InstalledSHA != "" {
		t.Errorf("after the unit was put back: %+v", q)
	}

	// with the check turned off nothing is read
	e.cfg.UnitCheck = 0
	e.build()
	e.write("gufo.container", foreign)
	if q = queue(); q.Installed != "baseline" {
		t.Errorf("check off: installed = %q", q.Installed)
	}
	e.write("gufo.container", baseline)
}

// watch runs the runner until ok says so, asking for the queue state on the way.
func (e *env) watch(ok func(q *domain.QueueState) bool) {
	e.t.Helper()
	e.run(func() bool {
		q, err := e.svc.Queue(context.Background())
		if err != nil {
			e.t.Fatal(err)
		}
		return ok(q)
	}, nil)
}

func TestProgressOfTheRunningJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()

	// a tool that reports: a fraction, and the queue's run moves with it
	e.add("says", base, 5, "--spans", "30", "--sleep", "0.03", "--progress", "yes")
	e.add("next", base, 0)
	var seen *domain.QueueState
	var detail *service.JobDetail
	e.watch(func(q *domain.QueueState) bool {
		if q.Progress != nil && q.Progress.Report != nil && q.Progress.Report.Done >= 5 && q.CurrentJob == "says" {
			seen = q
			detail, _ = e.svc.Get(ctx, "says")
		}
		return seen != nil
	})
	p := seen.Progress
	if p.Step != 1 || p.Steps != 1 || p.Fraction == nil || *p.Fraction <= 0 || *p.Fraction > 1 || p.Report.Total != 30 || p.Report.Unit != "spans" {
		t.Fatalf("progress of a reporting tool: %+v report %+v", p, p.Report)
	}
	if strings.Contains(p.Report.Current, "PRIVATE") || strings.Contains(p.Report.Unit, "PRIVATE") {
		t.Errorf("free text got through: %+v", p.Report)
	}
	if p.StepEtaSeconds == nil || *p.StepEtaSeconds <= 0 || *p.StepEtaSeconds > 30 {
		t.Errorf("an estimate from the step's own rate: %v", p.StepEtaSeconds)
	}
	run := seen.Run
	if run == nil || run.Total != 2 || run.Running != 1 || run.Pending != 1 || run.Finished != 0 || run.Fraction != *p.Fraction/2 {
		t.Errorf("the queue's run: %+v", run)
	}
	if run.EtaSeconds != nil {
		t.Error("the pending job has no history: no estimate for the queue")
	}
	if detail == nil || detail.Progress == nil || detail.Progress.Fraction == nil {
		t.Errorf("job detail carries the progress: %+v", detail)
	}
	order, _ := e.svc.Order(ctx)
	if len(order) != 1 || order[0].StartsInSeconds != nil {
		t.Errorf("no start time without a basis: %+v", order)
	}

	// a job added while the run goes on makes the total larger
	e.add("late", base, 0)
	q, _ := e.svc.Queue(ctx)
	if q.Run.Total != 3 || q.Run.Fraction >= run.Fraction+0.34 {
		t.Errorf("a job added mid-run: %+v", q.Run)
	}

	e.runAll()
	if got := e.job("says").Run.Steps[0].Progress; got == nil || got.Done != 30 || got.Total != 30 {
		t.Errorf("the last report is kept: %+v", got)
	}
	if q, _ = e.svc.Queue(ctx); q.Run != nil || q.Progress != nil {
		t.Errorf("an empty queue has no run: %+v %+v", q.Run, q.Progress)
	}
	if d, _ := e.svc.Get(ctx, "says"); d.Progress != nil {
		t.Error("a finished job has no progress")
	}

	// tools that say nothing, or nonsense: the step is known, a fraction is not
	for id, extra := range map[string][]string{"silent": {"--spans", "12", "--sleep", "0.05"}, "nonsense": {"--spans", "12", "--sleep", "0.05", "--progress", "bad"}} {
		e.add(id, base, 0, extra...)
		var got *domain.JobProgress
		spans := 0
		e.watch(func(q *domain.QueueState) bool {
			if q.CurrentJob == id && q.CurrentStep != "" {
				got = q.Progress
				spans = e.job(id).Run.Steps[0].Spans
			}
			return got != nil && spans >= 3 // well after several guard polls
		})
		if got.Step != 1 || got.Fraction != nil || got.Report != nil || got.StepEtaSeconds != nil {
			t.Errorf("%s: %+v", id, got)
		}
		q, _ := e.svc.Queue(ctx)
		if q.Run == nil || q.Run.Total != 1 || q.Run.Fraction != 0 {
			t.Errorf("%s: a new run starts at nothing: %+v", id, q.Run)
		}
		e.runAll()
	}
}

func TestQueueEstimates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	same := []string{"--spans", "3", "--sleep", "0.1"}

	// two finished runs of the same work are not a basis
	e.add("h1", base, 0, same...)
	e.add("h2", base, 0, same...)
	e.runAll()
	if err := e.svc.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	e.add("w1", base, 0, same...)
	if err := e.svc.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if q, _ := e.svc.Queue(ctx); q.Run == nil || q.Run.EtaSeconds != nil || q.Run.Total != 1 || q.Run.Finished != 0 {
		t.Errorf("two samples: %+v", q.Run)
	}
	e.runAll()

	// three are: a job of the same work gets a time, another kind of work takes it away
	e.add("w2", base, 0, same...)
	e.add("w3", base, 0, same...)
	q, _ := e.svc.Queue(ctx)
	if q.Run == nil || q.Run.EtaSeconds == nil || *q.Run.EtaSeconds < 0.5 || *q.Run.EtaSeconds > 20 {
		t.Fatalf("three samples: %+v", q.Run)
	}
	order, _ := e.svc.Order(ctx)
	if order[0].StartsInSeconds == nil || *order[0].StartsInSeconds != 0 || order[1].StartsInSeconds == nil || *order[1].StartsInSeconds <= 0 {
		t.Errorf("start times: %+v %+v", order[0].StartsInSeconds, order[1].StartsInSeconds)
	}

	// paused: the bar stays, the time goes
	if err := e.svc.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	q, _ = e.svc.Queue(ctx)
	if q.Run == nil || q.Run.Total != 2 || q.Run.EtaSeconds != nil {
		t.Errorf("paused: %+v", q.Run)
	}
	if order, _ = e.svc.Order(ctx); order[0].StartsInSeconds != nil {
		t.Error("paused: no start times")
	}
	if err := e.svc.Resume(ctx); err != nil {
		t.Fatal(err)
	}

	// a job whose work was never seen: no time for the queue, none for the jobs behind it
	e.add("odd", base, 5, "--spans", "4")
	q, _ = e.svc.Queue(ctx)
	if q.Run.EtaSeconds != nil {
		t.Errorf("unknown work ahead: %+v", q.Run)
	}
	if _, err := e.svc.Cancel(ctx, "odd"); err != nil {
		t.Fatal(err)
	}

	// a server restart ahead adds its usual time (the first job of this test started the
	// server, so one restart has been timed)
	if rs := e.job("h1").Run.RestartSeconds; rs <= 0 {
		t.Fatalf("the first start of the server was timed: %v", rs)
	}
	q, _ = e.svc.Queue(ctx)
	plain := *q.Run.EtaSeconds
	e.add("var", ram16, -5, same...)
	q, _ = e.svc.Queue(ctx)
	if q.Run.EtaSeconds == nil || *q.Run.EtaSeconds <= plain+e.job("h1").Run.RestartSeconds*0.99 {
		t.Errorf("a restart ahead: %+v, without it %v", q.Run.EtaSeconds, plain)
	}
	order, _ = e.svc.Order(ctx)
	if last := order[len(order)-1]; last.ID != "var" || !last.RestartBefore || last.StartsInSeconds == nil {
		t.Errorf("the job behind the restart: %+v", last)
	}
	e.runAll()
}

// countHook runs a function once, just before the jobs are counted.
type countHook struct {
	domain.Store
	before atomic.Pointer[func()]
}

func (c *countHook) CountJobs(ctx context.Context) (map[domain.JobState]int, error) {
	if f := c.before.Swap(nil); f != nil {
		(*f)()
	}
	return c.Store.CountJobs(ctx)
}

func TestAJobThatStartsWhileTheQueueIsReadIsNotMissing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hook := &countHook{Store: e.store}
	e.store = hook
	e.build()
	e.add("starts", base, 0, "--spans", "100", "--sleep", "0.05")

	// the runner's side of the answer is read while nothing runs; then the job starts
	stop := func() {}
	start := func() {
		stop = e.startRunner()
		e.waitState("starts", domain.JobRunning)
	}
	hook.before.Store(&start)
	q, err := e.svc.Queue(context.Background())
	stop()
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "pending", q.Counts["pending"], 0)
	eq(t, "current job", q.CurrentJob, "starts")
}
