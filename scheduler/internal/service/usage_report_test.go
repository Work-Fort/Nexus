package service_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func ms(t time.Time) int64 { return t.UnixMilli() }

func (e *env) insertUsage(machine, lane string, slot int, kind, job, owner, jobKind string, from, to time.Time, approx bool) {
	e.t.Helper()
	end := ms(to)
	err := e.store.UsageInsert(context.Background(), &domain.UsageInterval{Machine: machine, Lane: lane, Slot: slot, Kind: kind, JobID: job, Owner: owner,
		JobKind: jobKind, StartMS: ms(from), EndMS: &end, Source: domain.UsageSourceLive, Approx: approx})
	if err != nil {
		e.t.Fatal(err)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

// The summary splits days exactly at local midnight, keeps up its own accounting (busy,
// idle, down, unrecorded) and gives both utilization figures.
func TestUsageSummaryDaysAndUtilization(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("Z", 12*3600)
	e := newEnv(t)
	now := time.Date(2026, 3, 3, 12, 0, 0, 0, zone)
	e.cfg.Now = func() time.Time { return now }
	e.cfg.Usage.Location = zone
	e.cfg.MachineName = "box"
	e.build()
	d := func(day, h, m int) time.Time { return time.Date(2026, 3, day, h, m, 0, 0, zone) }
	// day 1: busy 22:00 on the 1st to 02:00 on the 2nd (job a, kind speed, approximate half), idle, down
	e.insertUsage("box", "main", 0, domain.UsageStep, "a", "ann", "speed", d(1, 22, 0), d(2, 0, 0), false)
	e.insertUsage("box", "main", 0, domain.UsageStep, "a", "ann", "speed", d(2, 0, 0), d(2, 2, 0), true)
	e.insertUsage("box", "main", 0, domain.UsageIdleEmpty, "", "", "", d(2, 2, 0), d(2, 6, 0), false)
	e.insertUsage("box", "main", 0, domain.UsageDaemonDown, "", "", "", d(2, 6, 0), d(2, 8, 0), false)
	e.insertUsage("box", "main", 0, domain.UsageStateChange, "", "", "", d(2, 8, 0), d(2, 9, 0), false)
	e.insertUsage("box", "main", 0, domain.UsagePausedHold, "b", "bob", "", d(2, 9, 0), d(2, 12, 0), false)
	e.insertUsage("box", "background", 1, domain.UsageStep, "bg", "bob", "other", d(2, 0, 0), d(2, 6, 0), false)
	sum, err := e.svc.UsageSummary(context.Background(), service.UsageSummaryQuery{From: "2026-03-01", To: "2026-03-03"})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "zone", sum.Timezone, "Z")
	eq(t, "days", len(sum.Days), 3)
	lane := func(p service.UsagePeriod, l string) service.UsageLaneStat {
		for _, s := range p.Lanes {
			if s.Lane == l {
				return s
			}
		}
		t.Fatalf("no lane %s", l)
		return service.UsageLaneStat{}
	}
	d1, d2, d3 := lane(sum.Days[0], "main"), lane(sum.Days[1], "main"), lane(sum.Days[2], "main")
	// day 1: 2 h busy, the rest of the day before 22:00 is not recorded
	if !near(d1.BusyS, 7200) || !near(d1.WallS, 86400) || !near(d1.UnrecordedS, 86400-7200) {
		t.Errorf("day 1: %+v", d1)
	}
	// day 2: 2 h + 1 h + 3 h busy (3 h of it paused), 4 h idle, 2 h down; 12 h to now
	if !near(d2.BusyS, 6*3600) || !near(d2.PausedHoldS, 3*3600) || !near(d2.IdleS, 4*3600) || !near(d2.DownS, 2*3600) || !near(d2.ApproxBusyS, 7200) {
		t.Errorf("day 2: %+v", d2)
	}
	if !near(d2.WallS, 86400) || !near(d2.UnrecordedS, 86400-12*3600-0) && !near(d2.UnrecordedS, 12*3600) {
		t.Errorf("day 2 wall/unrecorded: %+v", d2)
	}
	if d2.Utilization == nil || !near(*d2.Utilization, 6.0/24) || d2.UtilizationActive == nil || !near(*d2.UtilizationActive, 6.0/10) {
		t.Errorf("day 2 utilization: %v %v", d2.Utilization, d2.UtilizationActive)
	}
	// day 3 is today: wall is the time up to now (12 h), nothing recorded
	if !near(d3.WallS, 12*3600) || !near(d3.UnrecordedS, 12*3600) || d3.BusyS != 0 || d3.UtilizationActive != nil {
		t.Errorf("day 3: %+v", d3)
	}
	// the background lane: one slot, 6 h
	if bg := lane(sum.Days[1], "background"); !near(bg.BusyS, 6*3600) || bg.Slots != 1 {
		t.Errorf("background: %+v", bg)
	}
	// totals tile: busy + idle + down + unrecorded = wall
	for _, s := range sum.Total {
		if !near(s.BusyS+s.IdleS+s.DownS+s.UnrecordedS, s.WallS) {
			t.Errorf("total does not tile: %+v", s)
		}
	}
	// the by-kind table: speed 4 h (2 h approximate), overhead 1 h, other (the paused job, the background)
	kinds := map[string]service.UsageGroup{}
	for _, g := range sum.ByKind {
		kinds[g.Name] = g
	}
	if g := kinds["speed"]; !near(g.BusyS, 4*3600) || !near(g.ApproxS, 2*3600) {
		t.Errorf("speed: %+v", g)
	}
	if g := kinds[service.UsageOverhead]; !near(g.BusyS, 3600) {
		t.Errorf("overhead: %+v", g)
	}
	if g := kinds["other"]; !near(g.BusyS, 9*3600) || !near(g.MainS, 3*3600) || !near(g.BackgroundS, 6*3600) {
		t.Errorf("other: %+v", g)
	}
	owners := map[string]service.UsageGroup{}
	for _, g := range sum.ByOwner {
		owners[g.Name] = g
	}
	if g := owners["ann"]; !near(g.BusyS, 4*3600) {
		t.Errorf("ann: %+v", g)
	}
	if g := owners["bob"]; !near(g.BusyS, 9*3600) {
		t.Errorf("bob: %+v", g)
	}
	// weeks: all three days fall in one week (Sunday the 1st... the week of Monday 23 Feb, then Monday 2 Mar)
	if len(sum.Weeks) != 2 || sum.Weeks[0].Start != "2026-03-01" || sum.Weeks[0].End != "2026-03-01" || sum.Weeks[1].Start != "2026-03-02" {
		t.Errorf("weeks: %+v", sum.Weeks)
	}
}

func TestUsageSummaryDefaultsAndLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	sum, err := e.svc.UsageSummary(context.Background(), service.UsageSummaryQuery{})
	if err != nil || len(sum.Days) != 7 || len(sum.Machines) != 1 || len(sum.Total) != 2 {
		t.Fatalf("%v %+v", err, sum)
	}
	if _, err := e.svc.UsageSummary(context.Background(), service.UsageSummaryQuery{From: "2020-01-01", To: "2026-01-01"}); err == nil {
		t.Error("a range of six years was accepted")
	}
	if _, err := e.svc.UsageSummary(context.Background(), service.UsageSummaryQuery{From: "2026-01-01"}); err == nil {
		t.Error("from without to was accepted")
	}
}

// Machine energy of a day is taken from the readings across the day, and is partial when an
// edge falls between two readings.
func TestUsageSummaryEnergyPerDay(t *testing.T) {
	t.Parallel()
	zone := time.UTC
	e := newEnv(t)
	now := time.Date(2026, 3, 3, 12, 0, 0, 0, zone)
	e.cfg.Now = func() time.Time { return now }
	e.cfg.MachineName = "box"
	e.build()
	save := func(at time.Time, uj uint64) {
		if err := e.store.UsageSaveReading(context.Background(), domain.EnergyReading{Machine: "box", AtMS: ms(at), EnergyUJ: uj, RangeUJ: 1_000_000_000}); err != nil {
			t.Fatal(err)
		}
	}
	// midnight to midnight on the 1st: 600 J, a wrap in the middle; the 2nd: edges interpolated
	save(time.Date(2026, 3, 1, 0, 0, 0, 0, zone), 900_000_000)
	save(time.Date(2026, 3, 1, 12, 0, 0, 0, zone), 100_000_000) // +200 J over the wrap
	save(time.Date(2026, 3, 2, 0, 0, 0, 0, zone), 500_000_000)  // +400 J
	save(time.Date(2026, 3, 2, 18, 0, 0, 0, zone), 800_000_000) // +300 J
	sum, err := e.svc.UsageSummary(context.Background(), service.UsageSummaryQuery{From: "2026-03-01", To: "2026-03-02"})
	if err != nil {
		t.Fatal(err)
	}
	en := func(i int) service.UsageEnergy { return sum.Days[i].Energy[0] }
	if en(0).Wh == nil || math.Abs(*en(0).Wh-600.0/3600) > 1e-6 || !en(0).Partial {
		// a gap of 12 h between readings is more than the counter is trusted over
		t.Errorf("day 1: %+v", en(0))
	}
	if en(1).Wh == nil || math.Abs(*en(1).Wh-300.0/3600) > 1e-6 {
		t.Errorf("day 2: %+v", en(1))
	}
	if !en(1).Partial {
		t.Errorf("day 2 ends after the last reading: partial")
	}
}
