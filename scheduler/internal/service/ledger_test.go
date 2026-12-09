package service_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type laneRows map[string][]domain.UsageInterval

// usage returns the ledger's intervals by lane ("main", "background/1"), in time order.
func (e *env) usage() laneRows {
	e.t.Helper()
	ivs, err := e.store.UsageList(context.Background(), domain.UsageFilter{Slot: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	out := laneRows{}
	for _, iv := range ivs {
		k := iv.Lane
		if iv.Lane != domain.UsageMainLane {
			k = fmt.Sprintf("%s/%d", iv.Lane, iv.Slot)
		}
		out[k] = append(out[k], iv)
	}
	return out
}

func (e *env) ledgerMachine(name string) {
	e.cfg.MachineName = name
	e.build()
}

// assertTiled: in every lane each interval starts where the one before it ended, only the
// last one may be open, and every kind is one the ledger defines.
func assertTiled(t *testing.T, rows laneRows) {
	t.Helper()
	for lane, ivs := range rows {
		for i, iv := range ivs {
			if !slices.Contains(domain.UsageKinds(), iv.Kind) {
				t.Errorf("%s: unknown kind %q", lane, iv.Kind)
			}
			if iv.EndMS == nil {
				if i != len(ivs)-1 {
					t.Errorf("%s: interval %d (%s) is open but is not the last", lane, iv.ID, iv.Kind)
				}
			} else if *iv.EndMS < iv.StartMS {
				t.Errorf("%s: interval %d ends before it starts", lane, iv.ID)
			}
			if i > 0 {
				prev := ivs[i-1]
				if prev.EndMS == nil || *prev.EndMS != iv.StartMS {
					t.Errorf("%s: %s (id %d) starts at %d but %s (id %d) ended at %v: a gap or an overlap", lane, iv.Kind, iv.ID, iv.StartMS, prev.Kind, prev.ID, prev.EndMS)
				}
			}
		}
	}
}

func usageKinds(ivs []domain.UsageInterval) []string {
	var out []string
	for _, iv := range ivs {
		out = append(out, iv.Kind)
	}
	return out
}

func find(ivs []domain.UsageInterval, kind, job string) *domain.UsageInterval {
	for i := range ivs {
		if ivs[i].Kind == kind && ivs[i].JobID == job {
			return &ivs[i]
		}
	}
	return nil
}

// A job's life is a run of intervals with no gap and no overlap: its install, its step with
// the job's owner, step and tool, and idle time around it; the stop closes the lanes into
// daemon_down.
func TestLedgerTilesAJobsLife(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	e.add("m1", ram16, 5, "--spans", "2")
	e.runAll()
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	if len(main) < 4 {
		t.Fatalf("main lane: %v", usageKinds(main))
	}
	for _, iv := range main {
		if iv.Machine != "box" {
			t.Errorf("machine %q", iv.Machine)
		}
	}
	eq(t, "first kind (the job was queued before the daemon started)", main[0].Kind, domain.UsageInstall)
	inst := find(main, domain.UsageInstall, "m1")
	step := find(main, domain.UsageStep, "m1")
	if inst == nil || step == nil {
		t.Fatalf("no install or step interval for m1: %v", usageKinds(main))
	}
	eq(t, "install owner", inst.Owner, "tester")
	eq(t, "install server", inst.ServerKind, "variant")
	eq(t, "step tool", step.Tool, "fake")
	eq(t, "step name", step.Step, e.job("m1").Run.Steps[0].Name)
	eq(t, "step job kind", step.JobKind, domain.KindOther)
	eq(t, "step kind source", step.KindSource, domain.KindFromDefault)
	if step.Approx || step.Source != domain.UsageSourceLive {
		t.Errorf("a live interval is exact: %+v", step)
	}
	if *inst.EndMS > step.StartMS {
		t.Errorf("install ends after the step starts")
	}
	last := main[len(main)-1]
	if last.Kind != domain.UsageDaemonDown || last.EndMS != nil {
		t.Errorf("the stop leaves an open daemon_down: %+v", last)
	}
	bg := rows["background/1"]
	eq(t, "background slot", fmt.Sprint(usageKinds(bg)), fmt.Sprint([]string{domain.UsageIdleEmpty, domain.UsageDaemonDown}))
}

// A paused job that holds the server keeps the lane: paused_hold, then (resumed) install
// again; each daemon stop and start is a daemon_down between exact edges.
func TestLedgerPausedHoldAcrossARestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	ctx := context.Background()
	e.add("g1", ram16, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.add("other", ram8, 1)
	e.run(e.is("g1", domain.JobPaused), func() {
		e.stepWith("g1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "g1", "", ""); err != nil {
			t.Error(err)
		}
	})
	e.build()
	end := time.Now().Add(700 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	if _, err := e.svc.ResumeJob(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	e.run(func() bool { return e.job("g1").State == domain.JobDone && e.queueEmpty() }, nil)
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	hold := find(main, domain.UsagePausedHold, "g1")
	if hold == nil {
		t.Fatalf("no paused_hold: %v", usageKinds(main))
	}
	eq(t, "hold owner", hold.Owner, "tester")
	eq(t, "hold server", hold.ServerKind, "variant")
	if other := find(main, domain.UsageStep, "other"); other == nil || other.StartMS < *hold.EndMS {
		t.Errorf("the other job ran while g1 held the server: %+v", other)
	}
	downs := 0
	for _, iv := range main {
		if iv.Kind == domain.UsageDaemonDown && iv.EndMS != nil {
			downs++
			if iv.Approx || iv.Source != domain.UsageSourceLive {
				t.Errorf("a clean stop's down time is exact: %+v", iv)
			}
		}
		if iv.Kind == domain.UsageStep && iv.JobID == "other" && iv.Approx {
			t.Errorf("approximate live interval: %+v", iv)
		}
	}
	if downs != 2 {
		t.Errorf("down intervals: %d, want 2 (%v)", downs, usageKinds(main))
	}
	// the held job's second life starts with an install, not a step
	installs := 0
	for _, iv := range main {
		if iv.Kind == domain.UsageInstall && iv.JobID == "g1" {
			installs++
		}
	}
	if installs < 2 {
		t.Errorf("g1 installs: %d, want its start and its resume: %v", installs, usageKinds(main))
	}
}

// A daemon that was killed leaves intervals open. The next daemon closes them at the last
// heartbeat (marked approximate), records the time up to now as daemon_down, and a step it
// takes over that was still running turns that down time into the step's (approximate).
func TestLedgerCrashRecoveryAndATakenOverStep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	ctx := context.Background()
	e.persistHeld("held", nil, nil)
	// the history was rebuilt at an earlier start: this test is about the recovery
	if err := e.store.UsageSetMeta(ctx, "backfill_done", "1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	start := now.Add(-20 * time.Second).UnixMilli()
	hb := now.Add(-8 * time.Second).UnixMilli()
	for _, iv := range []domain.UsageInterval{
		{Machine: "box", Lane: domain.UsageMainLane, Kind: domain.UsageStep, JobID: "held", Owner: "tester", Step: "01-fake", Tool: "fake", StartMS: start},
		{Machine: "box", Lane: domain.LaneBackground, Slot: 1, Kind: domain.UsageIdleEmpty, StartMS: start},
	} {
		iv := iv
		iv.Source = domain.UsageSourceLive
		if _, err := e.store.UsageTransition(ctx, domain.UsageLane{Machine: iv.Machine, Lane: iv.Lane, Slot: iv.Slot}, iv.StartMS, &iv); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.UsageHeartbeat(ctx, hb); err != nil {
		t.Fatal(err)
	}
	proc := heldProc{done: make(chan struct{})}
	e.buildWithSteps(heldRunner{proc: proc})
	stop := e.startDaemon()
	e.await("the step to be taken over", func() bool { return e.job("held").Run.Steps[0].Attached == 1 }, stop)
	close(proc.done)
	e.await("the job to finish", func() bool { return e.job("held").State == domain.JobDone }, stop)
	stop()
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	if len(main) < 3 {
		t.Fatalf("main lane: %v", usageKinds(main))
	}
	a, b, c := main[0], main[1], main[2]
	if a.Kind != domain.UsageStep || !a.Approx || a.Source != domain.UsageSourceRecovered || a.StartMS != start || *a.EndMS != hb {
		t.Errorf("the interval left open ends at the heartbeat, approximate: %+v", a)
	}
	if b.Kind != domain.UsageStep || !b.Approx || b.JobID != "held" || b.StartMS != hb {
		t.Errorf("the down time of a taken-over running step is the step's, approximate: %+v", b)
	}
	if c.Kind != domain.UsageStep || c.Approx || c.Source != domain.UsageSourceLive || c.StartMS != *b.EndMS {
		t.Errorf("the taken-over step goes on live: %+v", c)
	}
	bg := rows["background/1"]
	if len(bg) < 3 || bg[1].Kind != domain.UsageDaemonDown || !bg[1].Approx || bg[1].StartMS != hb {
		t.Errorf("background slot: %v", usageKinds(bg))
	}
}

// A clean stop followed by a start records the time between as daemon_down, exactly.
func TestLedgerCleanStopAndStart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	until := time.Now().Add(200 * time.Millisecond)
	e.run(func() bool { return time.Now().After(until) }, nil)
	time.Sleep(300 * time.Millisecond)
	e.build()
	until = time.Now().Add(200 * time.Millisecond)
	e.run(func() bool { return time.Now().After(until) }, nil)
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	eq(t, "kinds", fmt.Sprint(usageKinds(main)), fmt.Sprint([]string{domain.UsageIdleEmpty, domain.UsageDaemonDown, domain.UsageIdleEmpty, domain.UsageDaemonDown}))
	down := main[1]
	if down.Approx || down.Source != domain.UsageSourceLive {
		t.Errorf("exact: %+v", down)
	}
	if ms := *down.EndMS - down.StartMS; ms < 250 || ms > 2000 {
		t.Errorf("down time %d ms, want about 300", ms)
	}
}

// A background job occupies its slot while it runs and the slot is idle again after.
func TestLedgerBackgroundSlot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	e.submit(e.bg("b1", 0, "--spans", "2"))
	e.run(func() bool { return e.job("b1").State == domain.JobDone }, nil)
	rows := e.usage()
	assertTiled(t, rows)
	bg := rows["background/1"]
	if find(bg, domain.UsageStep, "b1") == nil {
		t.Fatalf("no step interval: %v", usageKinds(bg))
	}
	eq(t, "server kind", find(bg, domain.UsageStep, "b1").ServerKind, "any")
}

// A step's interval carries the kind of its tool from usage.kinds; a job's own kind
// overrides the tool's for every interval of the job; a tool with no kind counts as other.
func TestLedgerJobKinds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.Policy.JobKinds = []string{"eval", "speed"}
	e.cfg.Usage.Kinds = map[string]string{"fake": "speed"}
	e.ledgerMachine("box")
	e.add("plain", ram16, 5, "--spans", "1")
	e.submit(fmt.Sprintf(`{"id":"labelled","owner":"tester","priority":4,"kind":"eval","server":%s,"steps":[{"tool":"fake","args":["exp1","--marker",%q,"--spans","1"]}]}`, ram16, e.marker))
	e.runAll()
	main := e.usage()["main"]
	plain, labelled := find(main, domain.UsageStep, "plain"), find(main, domain.UsageStep, "labelled")
	if plain == nil || labelled == nil {
		t.Fatalf("intervals: %v", usageKinds(main))
	}
	eq(t, "plain kind", plain.JobKind+"/"+plain.KindSource, "speed/tool")
	eq(t, "labelled kind", labelled.JobKind+"/"+labelled.KindSource, "eval/job")
	if inst := find(main, domain.UsageInstall, "labelled"); inst == nil || inst.JobKind != "eval" || inst.KindSource != domain.KindFromJob {
		t.Errorf("install of the labelled job: %+v", inst)
	}
	if inst := find(main, domain.UsageInstall, "plain"); inst == nil || inst.JobKind != "speed" || inst.KindSource != domain.KindFromTool {
		t.Errorf("install of the plain job takes the kind of its first tool with one: %+v", inst)
	}
	if got := e.job("labelled").Spec.Kind; got != "eval" {
		t.Errorf("stored kind %q", got)
	}
}
