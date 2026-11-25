package sqlite_test

import (
	"context"
	"testing"

	"nexus/internal/domain"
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
