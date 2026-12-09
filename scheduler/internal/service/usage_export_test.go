package service_test

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func TestParseUsageTimeDatesAreMidnightInTheZone(t *testing.T) {
	t.Parallel()
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("no zone database")
	}
	from, err := service.ParseUsageTime("2026-03-29", berlin, false)
	if err != nil {
		t.Fatal(err)
	}
	to, err := service.ParseUsageTime("2026-03-29", berlin, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := from.UTC().Format(time.RFC3339); got != "2026-03-28T23:00:00Z" {
		t.Errorf("from %s", got)
	}
	if d := to.Sub(from); d != 23*time.Hour { // the day the clocks go forward
		t.Errorf("the day is %v, want 23h", d)
	}
	at, err := service.ParseUsageTime("2026-03-29T10:00:00+02:00", berlin, true)
	if err != nil || at.UTC().Format(time.RFC3339) != "2026-03-29T08:00:00Z" {
		t.Errorf("an instant is kept as it is: %v %v", at, err)
	}
	if _, err := service.ParseUsageTime("yesterday", berlin, false); err == nil {
		t.Error("a word was accepted as a date")
	}
}

func TestUsageExportRowsCSVAndPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	ctx := context.Background()
	e.add("m1", ram16, 5, "--spans", "1")
	e.runAll()
	day := time.Now().UTC().Format("2006-01-02")
	ex, err := e.svc.UsageIntervals(ctx, service.UsageQuery{From: day, To: day})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "timezone", ex.Timezone, "UTC")
	var step *service.UsageRow
	opens := 0
	for i, r := range ex.Intervals {
		if r.Kind == domain.UsageStep && r.JobID == "m1" {
			step = &ex.Intervals[i]
		}
		if r.Open {
			opens++
			if r.EndUTC != "" || r.Seconds != nil {
				t.Errorf("an open interval has no end: %+v", r)
			}
		} else if r.Seconds == nil || r.EndUTC == "" {
			t.Errorf("a closed interval has an end and a length: %+v", r)
		}
		if r.Machine != "box" {
			t.Errorf("machine %q", r.Machine)
		}
	}
	if step == nil || step.Class != "busy" || step.Owner != "tester" || step.Tool != "fake" || step.Approx || step.Source != "live" {
		t.Fatalf("step row: %+v", step)
	}
	if opens != 2 { // the main lane and the one background slot, both daemon_down after the stop
		t.Errorf("open rows: %d", opens)
	}
	// the same rows as CSV
	var sb strings.Builder
	if err := service.WriteUsageCSV(&sb, ex.Intervals); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(strings.NewReader(sb.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "csv rows", len(recs), len(ex.Intervals)+1)
	eq(t, "csv header", strings.Join(recs[0], ","), strings.Join(service.UsageCSVColumns, ","))
	for _, rec := range recs[1:] {
		if len(rec) != len(service.UsageCSVColumns) {
			t.Errorf("a row has %d fields: %v", len(rec), rec)
		}
	}
	// the range: a day far away has nothing; the filter by lane works
	none, err := e.svc.UsageIntervals(ctx, service.UsageQuery{From: "2001-01-01", To: "2001-01-02"})
	if err != nil || len(none.Intervals) != 0 {
		t.Errorf("another day: %v %v", none, err)
	}
	slot := 1
	bg, err := e.svc.UsageIntervals(ctx, service.UsageQuery{Lane: "background", Slot: &slot})
	if err != nil || len(bg.Intervals) == 0 {
		t.Fatalf("background rows: %v %v", bg, err)
	}
	for _, r := range bg.Intervals {
		if r.Lane != "background" || r.Slot != 1 {
			t.Errorf("row of another lane: %+v", r)
		}
	}
	// paging
	all, _ := e.svc.UsageIntervals(ctx, service.UsageQuery{})
	first, err := e.svc.UsageIntervals(ctx, service.UsageQuery{Limit: 2})
	if err != nil || len(first.Intervals) != 2 || first.NextOffset == nil || *first.NextOffset != 2 {
		t.Fatalf("first page: %+v %v", first, err)
	}
	rest, err := e.svc.UsageIntervals(ctx, service.UsageQuery{Limit: len(all.Intervals), Offset: 2})
	if err != nil || rest.NextOffset != nil || len(rest.Intervals) != len(all.Intervals)-2 {
		t.Errorf("rest: %d rows, next %v, %v", len(rest.Intervals), rest.NextOffset, err)
	}
	// refusals
	for _, q := range []service.UsageQuery{{From: "soon"}, {To: "later"}, {From: "2026-03-02", To: "2026-03-01"}, {Lane: "side"}, {Limit: -1}} {
		if _, err := e.svc.UsageIntervals(ctx, q); err == nil {
			t.Errorf("%+v was accepted", q)
		} else if _, ok := service.IsValidation(err); !ok {
			t.Errorf("%+v: not a validation error: %v", q, err)
		}
	}
}
