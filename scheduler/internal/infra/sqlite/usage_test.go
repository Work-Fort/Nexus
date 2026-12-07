package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func mkOpen(lane string, slot int, kind string) *domain.UsageInterval {
	return &domain.UsageInterval{Kind: kind}
}

func TestUsageTransitionTilesAndDropsEmptyIntervals(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	lane := domain.UsageLane{Machine: "m", Lane: "main"}
	if c, err := s.UsageTransition(ctx, lane, 1000, mkOpen("main", 0, domain.UsageIdleEmpty)); err != nil || c != nil {
		t.Fatalf("first: %v %v", c, err)
	}
	// a change in the same millisecond leaves no interval of no length
	if _, err := s.UsageTransition(ctx, lane, 1000, mkOpen("main", 0, domain.UsageInstall)); err != nil {
		t.Fatal(err)
	}
	// a clock that went back is raised to the interval's start
	if _, err := s.UsageTransition(ctx, lane, 900, mkOpen("main", 0, domain.UsageStep)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UsageTransition(ctx, lane, 2500, mkOpen("main", 0, domain.UsageIdleEmpty)); err != nil {
		t.Fatal(err)
	}
	got, err := s.UsageList(ctx, domain.UsageFilter{Slot: -1})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("intervals: %+v", got)
	}
	if got[0].Kind != domain.UsageStep || got[0].StartMS != 1000 || got[0].EndMS == nil || *got[0].EndMS != 2500 {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].Kind != domain.UsageIdleEmpty || got[1].StartMS != 2500 || got[1].EndMS != nil {
		t.Errorf("second: %+v", got[1])
	}
	// one open interval per lane: another lane is independent
	other := domain.UsageLane{Machine: "m", Lane: "background", Slot: 1}
	if _, err := s.UsageTransition(ctx, other, 2000, mkOpen("background", 1, domain.UsageIdleEmpty)); err != nil {
		t.Fatal(err)
	}
	open, err := s.UsageOpen(ctx, "m")
	if err != nil || len(open) != 2 {
		t.Fatalf("open: %+v %v", open, err)
	}
	if hb, _ := s.UsageLastHeartbeat(ctx); hb != 2500 {
		t.Errorf("heartbeat %d", hb)
	}
}

func TestUsageInsertRefusesOverlapAndCloseNeedsAnOpenInterval(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	end := int64(200)
	a := &domain.UsageInterval{Machine: "m", Lane: "main", Kind: domain.UsageStep, StartMS: 100, EndMS: &end, Source: domain.UsageSourceBackfill, Approx: true}
	if err := s.UsageInsert(ctx, a); err != nil {
		t.Fatal(err)
	}
	end2 := int64(300)
	b := &domain.UsageInterval{Machine: "m", Lane: "main", Kind: domain.UsageStep, StartMS: 150, EndMS: &end2}
	if err := s.UsageInsert(ctx, b); err == nil {
		t.Error("an overlapping interval was stored")
	}
	b.StartMS = 200 // touching is not overlapping
	if err := s.UsageInsert(ctx, b); err != nil {
		t.Errorf("touching interval: %v", err)
	}
	if err := s.UsageClose(ctx, a.ID, 500, "live", false, ""); err == nil {
		t.Error("closed an interval that was not open")
	}
	got, _ := s.UsageList(ctx, domain.UsageFilter{Slot: -1, FromMS: 250, ToMS: 400})
	if len(got) != 1 || got[0].StartMS != 200 {
		t.Errorf("range: %+v", got)
	}
}

func TestUsageBackfillReplacesOnlyItsOwnRowsAndRollsBack(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	end := func(n int64) *int64 { return &n }
	live := domain.UsageInterval{Machine: "m", Lane: "main", Kind: domain.UsageIdleEmpty, StartMS: 100, EndMS: end(200), Source: domain.UsageSourceLive}
	if err := s.UsageInsert(ctx, &live); err != nil {
		t.Fatal(err)
	}
	build := func(first map[domain.UsageLane]int64) ([]domain.UsageInterval, error) {
		at := first[domain.UsageLane{Machine: "m", Lane: "main"}]
		return []domain.UsageInterval{{Lane: "main", Kind: domain.UsageStep, StartMS: 10, EndMS: end(at)}}, nil
	}
	tile := func(rows []domain.UsageInterval) error { return domain.CheckUsageTiling(rows) }
	for i := 0; i < 2; i++ { // twice: the second replaces the first's rows
		if err := s.UsageBackfill(ctx, "m", build, tile); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := s.UsageList(ctx, domain.UsageFilter{Machine: "m", Slot: -1})
	if len(rows) != 2 || rows[0].Source != domain.UsageSourceBackfill || rows[0].Machine != "m" || rows[1].Source != domain.UsageSourceLive {
		t.Fatalf("rows: %+v", rows)
	}
	// a check that fails rolls everything back, including the deletion of the old rows
	err := s.UsageBackfill(ctx, "m", build, func([]domain.UsageInterval) error { return errors.New("refused") })
	if err == nil {
		t.Fatal("a failing check did not fail")
	}
	rows2, _ := s.UsageList(ctx, domain.UsageFilter{Machine: "m", Slot: -1})
	if len(rows2) != 2 || rows2[0].ID != rows[0].ID {
		t.Errorf("not rolled back: %+v", rows2)
	}
	// and so does a build that fails
	if err := s.UsageBackfill(ctx, "m", func(map[domain.UsageLane]int64) ([]domain.UsageInterval, error) { return nil, errors.New("no") }, tile); err == nil {
		t.Fatal("a failing build did not fail")
	}
	if rows3, _ := s.UsageList(ctx, domain.UsageFilter{Machine: "m", Slot: -1}); len(rows3) != 2 {
		t.Errorf("a failed build changed the rows: %+v", rows3)
	}
	// another machine's rows are not touched
	other := domain.UsageInterval{Machine: "n", Lane: "main", Kind: domain.UsageStep, StartMS: 1, EndMS: end(5), Source: domain.UsageSourceBackfill}
	if err := s.UsageInsert(ctx, &other); err != nil {
		t.Fatal(err)
	}
	if err := s.UsageBackfill(ctx, "m", build, tile); err != nil {
		t.Fatal(err)
	}
	if rs, _ := s.UsageList(ctx, domain.UsageFilter{Machine: "n", Slot: -1}); len(rs) != 1 {
		t.Errorf("another machine's rows: %+v", rs)
	}
}

func TestUsageMeta(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, ok, err := s.UsageMeta(ctx, "k"); err != nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
	if err := s.UsageSetMeta(ctx, "k", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UsageSetMeta(ctx, "k", "2"); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := s.UsageMeta(ctx, "k"); !ok || v != "2" {
		t.Errorf("%q %v", v, ok)
	}
}
