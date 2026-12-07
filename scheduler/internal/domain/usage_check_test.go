package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func ivl(lane string, slot int, start int64, end *int64) domain.UsageInterval {
	return domain.UsageInterval{Machine: "m", Lane: lane, Slot: slot, Kind: domain.UsageStep, StartMS: start, EndMS: end}
}

func p(n int64) *int64 { return &n }

func TestCheckUsageTiling(t *testing.T) {
	good := []domain.UsageInterval{ivl("main", 0, 0, p(10)), ivl("main", 0, 10, p(20)), ivl("main", 0, 20, nil),
		ivl("background", 1, 5, p(7)), ivl("background", 1, 7, p(9)), ivl("background", 2, 100, nil)}
	if err := domain.CheckUsageTiling(good); err != nil {
		t.Errorf("a clean tiling: %v", err)
	}
	for name, tc := range map[string]struct {
		rows []domain.UsageInterval
		want string
	}{
		"gap":                             {[]domain.UsageInterval{ivl("main", 0, 0, p(10)), ivl("main", 0, 11, p(20))}, "gap"},
		"overlap":                         {[]domain.UsageInterval{ivl("main", 0, 0, p(10)), ivl("main", 0, 9, p(20))}, "overlap"},
		"open middle":                     {[]domain.UsageInterval{ivl("main", 0, 0, nil), ivl("main", 0, 9, p(20))}, "open"},
		"empty":                           {[]domain.UsageInterval{ivl("main", 0, 5, p(5))}, "not after"},
		"other lane ok but this one gaps": {[]domain.UsageInterval{ivl("background", 1, 0, p(1)), ivl("background", 1, 3, p(4))}, "gap"},
	} {
		if err := domain.CheckUsageTiling(tc.rows); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// lanes of two machines are separate
	two := []domain.UsageInterval{ivl("main", 0, 0, p(10)), {Machine: "n", Lane: "main", Kind: domain.UsageStep, StartMS: 50, EndMS: p(60)}}
	if err := domain.CheckUsageTiling(two); err != nil {
		t.Errorf("two machines: %v", err)
	}
}
