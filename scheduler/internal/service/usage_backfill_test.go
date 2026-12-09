package service_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// setTimes gives a stored job the times and run record a finished run would have left.
func (e *env) setTimes(id string, start time.Time, finish *time.Time, mut func(j *domain.Job)) {
	e.t.Helper()
	j := e.job(id)
	j.StartedAt, j.FinishedAt = &start, finish
	if mut != nil {
		mut(j)
	}
	if err := e.store.UpdateJob(context.Background(), j); err != nil {
		e.t.Fatal(err)
	}
}

func tp(t time.Time) *time.Time { return &t }

func stepsAt(j *domain.Job, spans ...[2]time.Time) {
	for i, sp := range spans {
		j.Run.Steps = append(j.Run.Steps, domain.StepResult{Name: domain.StepName(i, j.Spec.Steps[i%len(j.Spec.Steps)]), Tool: "fake",
			Outcome: domain.OutcomeOK, StartedAt: tp(sp[0]), FinishedAt: tp(sp[1])})
	}
}

func rowsOf(ivs []domain.UsageInterval, kind string) (n int, secs float64) {
	for _, iv := range ivs {
		if iv.Kind == kind && iv.EndMS != nil {
			n++
			secs += float64(*iv.EndMS-iv.StartMS) / 1000
		}
	}
	return
}

// The history is rebuilt from the job records, every row approximate: a job's install,
// steps, collect; what no record explains is idle_unknown; a job whose span another job's
// record sits inside is cut around it; a background job gets the lowest free slot; and the
// lane stops at its first live row.
func TestBackfillRebuildsHistoryFromJobRecords(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	now := at(3000)
	e.cfg.Now = func() time.Time { return now }
	e.ledgerMachine("box")
	e.add("a", ram16, 5, "--spans", "1")
	e.add("c", ram16, 5, "--spans", "1")
	e.submit(e.bg("d", 0, "--spans", "1"))
	e.submit(e.bg("g", 0, "--spans", "1"))
	// a: installs for 60 s, two steps with 40 s between them, collects for 100 s. Its second step ran
	// again after a pause, so its record spans job c.
	e.setTimes("a", at(0), tp(at(1400)), func(j *domain.Job) {
		j.Run.RestartSeconds = 60
		stepsAt(j, [2]time.Time{at(60), at(660)}, [2]time.Time{at(700), at(1300)})
		j.Run.Steps[1].Resumes = 1
	})
	e.setTimes("c", at(800), tp(at(900)), func(j *domain.Job) { stepsAt(j, [2]time.Time{at(800), at(900)}) })
	e.setTimes("d", at(100), tp(at(520)), func(j *domain.Job) { stepsAt(j, [2]time.Time{at(110), at(500)}) })
	e.setTimes("g", at(200), tp(at(400)), func(j *domain.Job) { stepsAt(j, [2]time.Time{at(210), at(390)}) })
	// a live row on the main lane from 2000 s on
	end := at(2500).UnixMilli()
	if err := e.store.UsageInsert(context.Background(), &domain.UsageInterval{Machine: "box", Lane: "main", Kind: domain.UsageIdleEmpty,
		StartMS: at(2000).UnixMilli(), EndMS: &end, Source: domain.UsageSourceLive}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.svc.UsageBackfill(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Jobs != 4 || len(rep.Lanes) != 3 {
		t.Fatalf("report: %+v", rep)
	}
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	for _, r := range main {
		if r.Source == domain.UsageSourceLive {
			continue
		}
		if !r.Approx || r.ApproxReason == "" || r.Source != domain.UsageSourceBackfill || r.Machine != "box" {
			t.Errorf("a backfilled row must be approximate and say why: %+v", r)
		}
	}
	if n, s := rowsOf(main, domain.UsageInstall); n != 1 || s != 60 {
		t.Errorf("install: %d rows, %v s", n, s)
	}
	// steps: a1 600 s, a2 cut to 700-800 and 900-1300 (500 s), c 100 s
	if n, s := rowsOf(main, domain.UsageStep); n != 4 || s != 1200 {
		t.Errorf("steps: %d rows, %v s: %v", n, s, usageKinds(main))
	}
	if n, s := rowsOf(main, domain.UsageCollect); n != 1 || s != 100 {
		t.Errorf("collect: %d rows, %v s", n, s)
	}
	// unknown: 660-700 (40 s), 1400-2000 (600 s); and nothing before the first record
	if _, s := rowsOf(main, domain.UsageIdleUnknown); s != 640 {
		t.Errorf("idle_unknown: %v s", s)
	}
	if main[0].StartMS != at(0).UnixMilli() {
		t.Errorf("the history starts at the first job's start: %d", main[0].StartMS)
	}
	last := main[len(main)-1]
	if last.Source != domain.UsageSourceLive {
		t.Errorf("the live row stays: %+v", last)
	}
	if cutFound := strings.Contains(strings.Join(func() []string {
		var rs []string
		for _, r := range main {
			rs = append(rs, r.ApproxReason)
		}
		return rs
	}(), "|"), "cut around"); !cutFound {
		t.Error("a cut step does not say it was cut")
	}
	// a step carries its job's kind, owner and step
	if s := find(main, domain.UsageStep, "c"); s == nil || s.Owner != "tester" || s.Tool != "fake" || s.Step == "" || s.JobKind != "other" {
		t.Errorf("step of c: %+v", s)
	}
	// the background jobs overlap, so they have slots 1 and 2; time up to now is closed with idle_unknown
	for _, lane := range []string{"background/1", "background/2"} {
		if len(rows[lane]) == 0 || rows[lane][len(rows[lane])-1].EndMS == nil || *rows[lane][len(rows[lane])-1].EndMS != now.UnixMilli() {
			t.Errorf("%s: %v", lane, usageKinds(rows[lane]))
		}
	}
	if find(rows["background/1"], domain.UsageStep, "d") == nil || find(rows["background/2"], domain.UsageStep, "g") == nil {
		t.Errorf("slots: %v %v", usageKinds(rows["background/1"]), usageKinds(rows["background/2"]))
	}
	if n, _ := rowsOf(rows["background/1"], domain.UsageSetup); n != 1 {
		t.Errorf("setup of d: %v", usageKinds(rows["background/1"]))
	}

	// again: the same rows, none added
	before := e.usage()
	if _, err := e.svc.UsageBackfill(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := e.usage()
	for lane, ivs := range before {
		if len(after[lane]) != len(ivs) {
			t.Fatalf("%s: %d rows, then %d", lane, len(ivs), len(after[lane]))
		}
		for i := range ivs {
			a, b := ivs[i], after[lane][i]
			if a.Kind != b.Kind || a.StartMS != b.StartMS || *a.EndMS != *b.EndMS || a.JobID != b.JobID {
				t.Errorf("%s row %d changed: %+v then %+v", lane, i, a, b)
			}
		}
	}
}

// A backfill that would leave the ledger without a clean tiling changes nothing.
func TestBackfillRollsBackWhenTheRecordDoesNotTile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	e.cfg.Now = func() time.Time { return at(3000) }
	e.ledgerMachine("box")
	e.add("a", ram16, 5, "--spans", "1")
	e.setTimes("a", at(0), tp(at(100)), func(j *domain.Job) { stepsAt(j, [2]time.Time{at(10), at(90)}) })
	live := func(from, to int) {
		end := at(to).UnixMilli()
		if err := e.store.UsageInsert(context.Background(), &domain.UsageInterval{Machine: "box", Lane: "main", Kind: domain.UsageIdleEmpty,
			StartMS: at(from).UnixMilli(), EndMS: &end, Source: domain.UsageSourceLive}); err != nil {
			t.Fatal(err)
		}
	}
	live(2000, 2100)
	if _, err := e.svc.UsageBackfill(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := e.usage()["main"]
	// a second live row with a gap before it: the ledger does not tile, whatever backfill does
	live(2200, 2300)
	e.setTimes("a", at(0), tp(at(120)), func(j *domain.Job) { j.Run.Steps = nil; stepsAt(j, [2]time.Time{at(10), at(110)}) })
	if _, err := e.svc.UsageBackfill(context.Background()); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("want a tiling error, got %v", err)
	}
	after := e.usage()["main"]
	if len(after) != len(before)+1 {
		t.Fatalf("rows: %d before, %d after the failed backfill (the live one added)", len(before), len(after))
	}
	for i := range before {
		if before[i].Kind != after[i].Kind || *before[i].EndMS != *after[i].EndMS {
			t.Errorf("row %d changed by a backfill that failed: %+v then %+v", i, before[i], after[i])
		}
	}
}

// The first start with a ledger rebuilds the history once, and the live ledger begins where
// it ends: the whole record tiles. A second start does not run it again.
func TestBackfillRunsOnceAtStartupAndMeetsTheLiveRecord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	e.add("a", ram16, 5, "--spans", "1")
	now := time.Now()
	e.setTimes("a", now.Add(-time.Hour), tp(now.Add(-30*time.Minute)), func(j *domain.Job) {
		j.Run.RestartSeconds = 30
		stepsAt(j, [2]time.Time{now.Add(-59 * time.Minute), now.Add(-35 * time.Minute)})
	})
	e.add("b", ram16, 5, "--spans", "1")
	e.runAll()
	rows := e.usage()
	assertTiled(t, rows)
	main := rows["main"]
	if main[0].Source != domain.UsageSourceBackfill || find(main, domain.UsageStep, "a") == nil {
		t.Fatalf("the history is not in the ledger: %v", usageKinds(main))
	}
	if find(main, domain.UsageStep, "b") == nil {
		t.Errorf("the live job is missing: %v", usageKinds(main))
	}
	n, _ := rowsOf(main, domain.UsageStep)
	// a second Run does not rebuild
	e.add("c", ram16, 5, "--spans", "1")
	e.runAll()
	rows = e.usage()
	assertTiled(t, rows)
	back := 0
	for _, r := range rows["main"] {
		if r.Source == domain.UsageSourceBackfill {
			back++
		}
	}
	var first int
	for _, r := range main {
		if r.Source == domain.UsageSourceBackfill {
			first++
		}
	}
	if back != first {
		t.Errorf("backfill rows: %d, then %d", first, back)
	}
	if n2, _ := rowsOf(rows["main"], domain.UsageStep); n2 <= n {
		t.Errorf("steps %d then %d", n, n2)
	}
}
