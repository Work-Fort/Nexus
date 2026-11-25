package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

// EnergyReading is one reading of a machine's cumulative energy counter: the counter's
// value in microjoules and the value at which it wraps to zero (0: not known).
type EnergyReading struct {
	Machine  string `json:"machine"`
	AtMS     int64  `json:"at_ms"`
	EnergyUJ uint64 `json:"energy_uj"`
	RangeUJ  uint64 `json:"energy_range_uj"`
}

// EnergyMeter reads the machine's energy counter. The time of the reading is the
// caller's: it is stamped just before Read is called.
type EnergyMeter interface {
	Read(ctx context.Context) (EnergyReading, error)
}

// CommandOutput runs a program on the machine and returns what it printed. It is Run of
// ResourceCommands, for a command whose answer is its output: the output is cut at
// maxBytes, the program is killed after timeout, and an exit status that is not 0 is
// returned as it is (err is nil then).
type CommandOutput interface {
	Output(ctx context.Context, argv []string, timeout time.Duration, maxBytes int) (stdout []byte, exit int, err error)
}

// WattHoursPerMicrojoule: Wh = uJ / 3.6e9.
const microjoulesPerWattHour = 3.6e9

// WattHours converts microjoules to watt-hours.
func WattHours(uj float64) float64 { return uj / microjoulesPerWattHour }

// ErrEnergyReading says the probe's answer is not the line the daemon expects.
var ErrEnergyReading = errors.New("the energy probe's answer is not a JSON line with energy_uj and energy_range_uj")

// ParseEnergyLine reads the first non-empty line of a probe's output: a JSON object with at
// least "energy_uj" (the counter) and "energy_range_uj" (where it wraps). Other fields are
// ignored. Both are whole, non-negative numbers; the counter may not exceed the range when
// the range is given.
func ParseEnergyLine(out []byte) (energyUJ, rangeUJ uint64, err error) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal(line, &doc) != nil {
			return 0, 0, ErrEnergyReading
		}
		e, ok1 := wholeNumber(doc["energy_uj"])
		r, ok2 := wholeNumber(doc["energy_range_uj"])
		if !ok1 || !ok2 || (r > 0 && e > r) {
			return 0, 0, ErrEnergyReading
		}
		return e, r, nil
	}
	return 0, 0, ErrEnergyReading
}

// wholeNumber reads a JSON number that is a whole, non-negative value below 2^63 (SQLite's
// integers are signed), also when it is written as 1.5e11.
func wholeNumber(raw json.RawMessage) (uint64, bool) {
	s := string(bytes.TrimSpace(raw))
	if s == "" || s[0] == '"' {
		return 0, false
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n, n <= math.MaxInt64
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || f != math.Trunc(f) || f >= 1<<63 {
		return 0, false
	}
	return uint64(f), true
}

// EnergySnap is how near (milliseconds) a reading must be to an interval's edge to stand for
// it; EnergyMaxGap is the longest time between two readings that is still taken to hold at
// most one wrap of the counter.
const (
	EnergySnapMS   = 5000
	EnergyMaxGapMS = 35 * 60 * 1000
)

// EnergySeries is the readings of one machine, in time order.
type EnergySeries []EnergyReading

// SortEnergy puts readings in time order (stable, so equal times keep their order).
func SortEnergy(rs []EnergyReading) {
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].AtMS < rs[j].AtMS })
}

// step is the counter's change from reading a to the next one b, in microjoules. A counter
// that went down wrapped once (when the range is known); ok is false when it cannot be said.
func step(a, b EnergyReading) (delta uint64, ok bool) {
	if b.EnergyUJ >= a.EnergyUJ {
		return b.EnergyUJ - a.EnergyUJ, true
	}
	rng := b.RangeUJ
	if rng == 0 || a.EnergyUJ > rng {
		return 0, false
	}
	return b.EnergyUJ + rng - a.EnergyUJ, true
}

// EnergyDelta is the counter's change between two successive readings; ok is false when it
// cannot be said (a drop with no range).
func EnergyDelta(a, b EnergyReading) (uint64, bool) { return step(a, b) }

// nearest returns the index of the reading nearest to ms within EnergySnapMS, or -1.
func (s EnergySeries) nearest(ms int64) int {
	best, bestD := -1, int64(EnergySnapMS)+1
	for i, r := range s {
		d := r.AtMS - ms
		if d < 0 {
			d = -d
		}
		if d < bestD {
			best, bestD = i, d
		}
	}
	return best
}

// EnergyResult is an energy figure: Known says whether there is one, Partial that it rests on
// a stretch where a wrap could have gone unseen (readings further apart than EnergyMaxGapMS)
// or on an estimate between readings.
type EnergyResult struct {
	UJ      uint64
	Known   bool
	Partial bool
}

// Wh is the figure in watt-hours.
func (r EnergyResult) Wh() float64 { return WattHours(float64(r.UJ)) }

// Interval is the energy the counter counted between the readings that stand for the
// interval's start and end: those nearest to them within EnergySnapMS. The changes between
// the readings in between are added up, a wrap counted from the range. Without a reading
// near either edge the energy is not known.
func (s EnergySeries) Interval(startMS, endMS int64) EnergyResult {
	i, j := s.nearest(startMS), s.nearest(endMS)
	if i < 0 || j < 0 || j < i {
		return EnergyResult{}
	}
	if i == j { // both edges stand for one reading: the energy is below what the readings resolve
		return EnergyResult{Known: true, Partial: endMS-startMS > 1000}
	}
	var sum uint64
	partial := false
	for k := i; k < j; k++ {
		d, ok := step(s[k], s[k+1])
		if !ok {
			return EnergyResult{}
		}
		sum += d
		if s[k+1].AtMS-s[k].AtMS > EnergyMaxGapMS {
			partial = true
		}
	}
	return EnergyResult{UJ: sum, Known: true, Partial: partial}
}

// Between is the energy from fromMS to toMS: the counter is followed through every reading
// (a wrap counted from the range) and read at the two edges, by interpolation between the
// readings around an edge that is not within EnergySnapMS of one. Partial is set when an
// edge was interpolated or readings lay further apart than EnergyMaxGapMS. It is not known
// when the readings do not reach both edges.
func (s EnergySeries) Between(fromMS, toMS int64) EnergyResult {
	if len(s) < 2 || toMS < fromMS {
		return EnergyResult{}
	}
	// the counter unwrapped into a cumulative series
	cum := make([]float64, len(s))
	partial := false
	for k := 1; k < len(s); k++ {
		d, ok := step(s[k-1], s[k])
		if !ok {
			return EnergyResult{}
		}
		cum[k] = cum[k-1] + float64(d)
	}
	at := func(ms int64) (float64, bool, bool) { // value, interpolated, found
		if k := s.nearest(ms); k >= 0 {
			return cum[k], false, true
		}
		if ms < s[0].AtMS || ms > s[len(s)-1].AtMS {
			return 0, false, false
		}
		k := sort.Search(len(s), func(i int) bool { return s[i].AtMS >= ms })
		a, b := s[k-1], s[k]
		f := float64(ms-a.AtMS) / float64(b.AtMS-a.AtMS)
		return cum[k-1] + f*(cum[k]-cum[k-1]), true, true
	}
	lo, li, ok1 := at(fromMS)
	hi, hiI, ok2 := at(toMS)
	if !ok1 || !ok2 {
		return EnergyResult{}
	}
	for k := 1; k < len(s); k++ {
		if s[k].AtMS < fromMS || s[k-1].AtMS > toMS {
			continue
		}
		if s[k].AtMS-s[k-1].AtMS > EnergyMaxGapMS {
			partial = true
		}
	}
	if hi < lo {
		return EnergyResult{}
	}
	uj := hi - lo
	if uj >= 1<<63 {
		return EnergyResult{}
	}
	return EnergyResult{UJ: uint64(math.Round(uj)), Known: true, Partial: partial || li || hiI}
}

// String names a reading for logs.
func (r EnergyReading) String() string {
	return fmt.Sprintf("%d uJ (range %d) at %d", r.EnergyUJ, r.RangeUJ, r.AtMS)
}
