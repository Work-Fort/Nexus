package domain_test

import (
	"math"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestParseEnergyLine(t *testing.T) {
	good := map[string][2]uint64{
		`{"energy_uj": 123456, "energy_range_uj": 262143328850}`:                                  {123456, 262143328850},
		"\n  \n" + `{"energy_range_uj":1000,"energy_uj":5,"package":"x","temp":41.5}` + "\nnoise": {5, 1000},
		`{"energy_uj": 1.5e9, "energy_range_uj": 2e9}`:                                            {1500000000, 2000000000},
		`{"energy_uj": 0, "energy_range_uj": 0}`:                                                  {0, 0},
	}
	for in, want := range good {
		e, r, err := domain.ParseEnergyLine([]byte(in))
		if err != nil || e != want[0] || r != want[1] {
			t.Errorf("%q: %d %d %v, want %v", in, e, r, err, want)
		}
	}
	for _, in := range []string{``, "\n\n", `energy_uj=5`, `{"energy_uj": 5}`, `{"energy_range_uj": 5}`, `{"energy_uj": -1, "energy_range_uj": 10}`,
		`{"energy_uj": "5", "energy_range_uj": 10}`, `{"energy_uj": 1.5, "energy_range_uj": 10}`, `{"energy_uj": 11, "energy_range_uj": 10}`,
		`{"energy_uj": 1e30, "energy_range_uj": 1e31}`, `[1,2]`} {
		if _, _, err := domain.ParseEnergyLine([]byte(in)); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func rd(at int64, uj, rng uint64) domain.EnergyReading {
	return domain.EnergyReading{AtMS: at, EnergyUJ: uj, RangeUJ: rng}
}

func TestEnergyIntervalSumsReadingsAndCountsAWrap(t *testing.T) {
	const rng = 1000
	s := domain.EnergySeries{rd(0, 100, rng), rd(60_000, 400, rng), rd(120_000, 900, rng), rd(180_000, 150, rng), rd(240_000, 350, rng)}
	for _, c := range []struct {
		name       string
		from, to   int64
		uj         uint64
		known, par bool
	}{
		{"one step", 0, 60_000, 300, true, false},
		{"two steps", 60_000, 120_000, 500, true, false},
		{"across the wrap: 900 up to the range, then 150 more", 120_000, 180_000, 250, true, false},
		{"all of it: 300 + 500 + 250 + 200", 0, 240_000, 1250, true, false},
		{"edges within the snap", 2_000, 62_000, 300, true, false},
		{"no reading near the start", 20_000, 60_000, 0, false, false},
		{"no reading near the end", 0, 100_000, 0, false, false},
		{"one reading for both edges, a second long", 59_500, 60_500, 0, true, false},
		{"one reading for both edges, a long interval", 56_000, 64_000, 0, true, true},
	} {
		got := s.Interval(c.from, c.to)
		if got.Known != c.known || got.Partial != c.par || (c.known && got.UJ != c.uj) {
			t.Errorf("%s: %+v, want %d known=%v partial=%v", c.name, got, c.uj, c.known, c.par)
		}
	}
	// a counter that went down with no range cannot be told from a reset
	if got := (domain.EnergySeries{rd(0, 500, 0), rd(60_000, 100, 0)}).Interval(0, 60_000); got.Known {
		t.Errorf("a drop with no range: %+v", got)
	}
	// readings further apart than a wrap can be excluded over: the figure is partial
	far := domain.EnergySeries{rd(0, 100, rng), rd(3_000_000, 600, rng)}
	if got := far.Interval(0, 3_000_000); !got.Known || !got.Partial || got.UJ != 500 {
		t.Errorf("far apart: %+v", got)
	}
}

func TestEnergyBetweenInterpolatesDayEdges(t *testing.T) {
	const rng = 10_000
	s := domain.EnergySeries{rd(0, 9_000, rng), rd(600_000, 1_000, rng), rd(1_200_000, 4_000, rng)}
	// 9000 -> wrap -> 1000 is 2000; 1000 -> 4000 is 3000: 5000 in all
	if got := s.Between(0, 1_200_000); !got.Known || got.Partial || got.UJ != 5000 {
		t.Errorf("whole: %+v", got)
	}
	// the middle edge is a reading, the end edge is half way to the next: exact start, estimated end
	got := s.Between(600_000, 900_000)
	if !got.Known || !got.Partial || got.UJ != 1500 {
		t.Errorf("half: %+v", got)
	}
	// edges outside the readings: not known
	if got := s.Between(-10_000, 600_000); got.Known {
		t.Errorf("before the first reading: %+v", got)
	}
	if got := s.Between(0, 1_300_000); got.Known {
		t.Errorf("after the last reading: %+v", got)
	}
	if got := (domain.EnergySeries{rd(0, 1, 10)}).Between(0, 0); got.Known {
		t.Errorf("one reading: %+v", got)
	}
}

func TestWattHours(t *testing.T) {
	if got := domain.WattHours(3.6e9); math.Abs(got-1) > 1e-12 {
		t.Errorf("3.6e9 uJ = %v Wh", got)
	}
}
