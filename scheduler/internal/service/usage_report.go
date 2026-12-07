package service

import (
	"context"
	"encoding/csv"
	"io"
	"sort"
	"strconv"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// UsageOverhead is the name, in the by-kind and by-owner tables, of busy time that belongs
// to no job: a state or the baseline installed with none, a restore after a job that is gone.
const UsageOverhead = "overhead"

// maxUsageDays bounds a summary's range, which has a row per day and lane.
const maxUsageDays = 400

// UsageSummaryQuery asks for the report of a range: dates (midnight in the configured zone;
// a To date includes that whole day) or RFC 3339 times. Empty: the last seven days up to and
// including today.
type UsageSummaryQuery struct {
	From, To string
	Machine  string
}

// UsageLaneStat is what one lane of one machine did in a period, in seconds (whole
// milliseconds underneath). The background lane's capacity is its slots times the time.
//
//	Wall         the capacity: the period's length (to now at most) times the lane's slots
//	Busy         a job (or a state change) held the lane; Paused and WaitResource are parts of it
//	Idle         recorded as idle; IdleByReason splits it
//	Down         the daemon was not running
//	Unrecorded   in no interval at all (before the ledger began): Wall - Busy - Idle - Down
//	Approx*      the part of that time whose intervals are marked approximate (a crash, a backfill)
//
// Utilization is Busy / Wall, down time and unrecorded time included in the Wall;
// UtilizationActive is Busy / (Busy + Idle), what the lane did of the time it was watched
// and not busy for lack of work. Either is null when its denominator is 0.
type UsageLaneStat struct {
	Machine           string             `json:"machine"`
	Lane              string             `json:"lane"`
	Slots             int                `json:"slots"`
	WallS             float64            `json:"wall_s"`
	BusyS             float64            `json:"busy_s"`
	PausedHoldS       float64            `json:"paused_hold_s"`
	WaitResourceS     float64            `json:"wait_resource_s"`
	IdleS             float64            `json:"idle_s"`
	IdleByReason      map[string]float64 `json:"idle_by_reason"`
	DownS             float64            `json:"down_s"`
	UnrecordedS       float64            `json:"unrecorded_s"`
	ApproxBusyS       float64            `json:"approx_busy_s"`
	ApproxIdleS       float64            `json:"approx_idle_s"`
	ApproxDownS       float64            `json:"approx_down_s"`
	Utilization       *float64           `json:"utilization"`
	UtilizationActive *float64           `json:"utilization_active"`
}

// UsageEnergy is the energy a machine's counter counted in a period, computed from the
// readings alone. Wh is null when the readings do not reach both ends of the period.
// Partial: an end was interpolated between two readings, or readings lay further apart
// than the counter can be trusted over.
type UsageEnergy struct {
	Machine string   `json:"machine"`
	Wh      *float64 `json:"wh"`
	Partial bool     `json:"partial"`
}

// UsagePeriod is one day, or one week (Monday to Sunday, cut at the range's ends), in the
// configured zone. Start is its first local date, End its last (inclusive).
type UsagePeriod struct {
	Start  string          `json:"start"`
	End    string          `json:"end"`
	Lanes  []UsageLaneStat `json:"lanes"`
	Energy []UsageEnergy   `json:"energy,omitempty"`
}

// UsageGroup is the busy time of one owner or one job kind over the range. Main and
// Background split it by lane. Energy is the sum of the energy of the main lane's
// intervals that have one (the background slots share the machine's counter, so their
// share is not separable): EnergyUnknownS is the main-lane time that has none.
type UsageGroup struct {
	Name           string   `json:"name"`
	BusyS          float64  `json:"busy_s"`
	MainS          float64  `json:"main_s"`
	BackgroundS    float64  `json:"background_s"`
	ApproxS        float64  `json:"approx_s"`
	EnergyWh       *float64 `json:"energy_wh"`
	EnergyPartial  bool     `json:"energy_partial"`
	EnergyUnknownS float64  `json:"energy_unknown_s"`
}

// UsageSummary is the report of a range.
type UsageSummary struct {
	Timezone string          `json:"timezone"`
	From     string          `json:"from"` // the range, as local times
	To       string          `json:"to"`
	Now      string          `json:"now"`
	Machines []string        `json:"machines"`
	Days     []UsagePeriod   `json:"days"`
	Weeks    []UsagePeriod   `json:"weeks"`
	Total    []UsageLaneStat `json:"total"`
	Energy   []UsageEnergy   `json:"energy,omitempty"` // over the whole range
	ByOwner  []UsageGroup    `json:"by_owner"`
	ByKind   []UsageGroup    `json:"by_kind"`
}

// acc adds up milliseconds of one lane in one period.
type acc struct {
	busy, paused, wait, idle, down     int64
	approxBusy, approxIdle, approxDown int64
	idleBy                             map[string]int64
}

func (a *acc) add(kind string, ms int64, approx bool) {
	switch domain.ClassOf(kind) {
	case domain.UsageBusy:
		a.busy += ms
		if approx {
			a.approxBusy += ms
		}
		switch kind {
		case domain.UsagePausedHold:
			a.paused += ms
		case domain.UsageWaitResource:
			a.wait += ms
		}
	case domain.UsageIdle:
		a.idle += ms
		if approx {
			a.approxIdle += ms
		}
		if a.idleBy == nil {
			a.idleBy = map[string]int64{}
		}
		a.idleBy[kind] += ms
	default:
		a.down += ms
		if approx {
			a.approxDown += ms
		}
	}
}

func (a *acc) addAll(b *acc) {
	a.busy, a.paused, a.wait, a.idle, a.down = a.busy+b.busy, a.paused+b.paused, a.wait+b.wait, a.idle+b.idle, a.down+b.down
	a.approxBusy, a.approxIdle, a.approxDown = a.approxBusy+b.approxBusy, a.approxIdle+b.approxIdle, a.approxDown+b.approxDown
	for k, v := range b.idleBy {
		if a.idleBy == nil {
			a.idleBy = map[string]int64{}
		}
		a.idleBy[k] += v
	}
}

func secs(ms int64) float64 { return float64(ms) / 1000 }

// stat turns the sums of a lane into its row. wallMS is the capacity.
func (a *acc) stat(machine, lane string, slots int, wallMS int64) UsageLaneStat {
	st := UsageLaneStat{Machine: machine, Lane: lane, Slots: slots, WallS: secs(wallMS), BusyS: secs(a.busy), PausedHoldS: secs(a.paused),
		WaitResourceS: secs(a.wait), IdleS: secs(a.idle), IdleByReason: map[string]float64{}, DownS: secs(a.down),
		ApproxBusyS: secs(a.approxBusy), ApproxIdleS: secs(a.approxIdle), ApproxDownS: secs(a.approxDown)}
	for k, v := range a.idleBy {
		st.IdleByReason[k] = secs(v)
	}
	if un := wallMS - a.busy - a.idle - a.down; un > 0 {
		st.UnrecordedS = secs(un)
	}
	if wallMS > 0 {
		u := float64(a.busy) / float64(wallMS)
		st.Utilization = &u
	}
	if a.busy+a.idle > 0 {
		u := float64(a.busy) / float64(a.busy+a.idle)
		st.UtilizationActive = &u
	}
	return st
}

// midnight is the start of the local day that follows the one t is in.
func nextMidnight(t time.Time, loc *time.Location) time.Time {
	y, m, d := t.In(loc).Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, loc)
}

func dayStart(t time.Time, loc *time.Location) time.Time {
	y, m, d := t.In(loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, loc)
}

// UsageSummary reports the ledger over a range: per day and per week and lane the busy,
// idle and down time and the utilization, busy time by owner and by job kind, and the
// machine's energy. Days are cut exactly at local midnight; sums are of whole
// milliseconds. Nothing is estimated: time that no interval covers is shown as unrecorded,
// and time that rests on approximate intervals is shown apart.
func (s *Service) UsageSummary(ctx context.Context, q UsageSummaryQuery) (*UsageSummary, error) {
	loc := s.cfg.Usage.location()
	now := time.Now()
	if s.cfg.Now != nil {
		now = s.cfg.Now()
	}
	nowMS := now.UnixMilli()
	from, to := q.From, q.To
	if from == "" && to == "" {
		today := dayStart(now, loc)
		to = today.Format("2006-01-02")
		from = today.AddDate(0, 0, -6).Format("2006-01-02")
	}
	if from == "" || to == "" {
		return nil, &domain.ValidationError{Problems: []string{"from and to: give both or neither"}}
	}
	fromMS, toMS, err := s.cfg.Usage.usageRange(from, to)
	if err != nil {
		return nil, err
	}
	if (toMS-fromMS)/(24*3600*1000) > maxUsageDays {
		return nil, &domain.ValidationError{Problems: []string{"to: the range is longer than 400 days"}}
	}
	end := min(toMS, nowMS) // the future is not counted
	ivs, err := s.store.UsageList(ctx, domain.UsageFilter{Machine: q.Machine, Slot: -1, FromMS: fromMS, ToMS: toMS})
	if err != nil {
		return nil, err
	}
	// days: local midnights cutting [from, to)
	type period struct {
		start, end int64 // ms
		week       int
	}
	var days []period
	var weeks []period
	for t := time.UnixMilli(fromMS).In(loc); t.UnixMilli() < toMS; {
		next := nextMidnight(t, loc)
		ds, de := t.UnixMilli(), min(next.UnixMilli(), toMS)
		if len(weeks) == 0 || t.Weekday() == time.Monday && ds > weeks[len(weeks)-1].start {
			weeks = append(weeks, period{start: ds})
		}
		weeks[len(weeks)-1].end = de
		days = append(days, period{start: ds, end: de, week: len(weeks) - 1})
		t = next
	}
	machines := map[string]bool{}
	if q.Machine != "" {
		machines[q.Machine] = true
	} else if s.cfg.MachineName != "" {
		machines[s.cfg.MachineName] = true
	}
	maxSlot := map[string]int{}
	maxBuildSlot := map[string]int{} // build slots, kept apart from the background ones
	for _, iv := range ivs {
		machines[iv.Machine] = true
		if iv.Lane == domain.LaneBuild {
			maxBuildSlot[iv.Machine] = max(maxBuildSlot[iv.Machine], iv.Slot)
		} else {
			maxSlot[iv.Machine] = max(maxSlot[iv.Machine], iv.Slot)
		}
	}
	var names []string
	for m := range machines {
		names = append(names, m)
	}
	sort.Strings(names)
	slotsOf := func(machine string) int {
		n := 1
		if s.cfg.Policy.BackgroundSlots > 0 {
			n = s.cfg.Policy.BackgroundSlots
		}
		return max(n, maxSlot[machine])
	}
	buildSlotsOf := func(machine string) int {
		n := 0
		if b := s.cfg.Policy.Builds; b != nil {
			n = max(b.Slots, 1)
		}
		return max(n, maxBuildSlot[machine])
	}
	type key struct {
		machine, lane string
		period        int
	}
	dayAcc, weekAcc, totAcc := map[key]*acc{}, map[key]*acc{}, map[key]*acc{}
	get := func(m map[key]*acc, k key) *acc {
		if m[k] == nil {
			m[k] = &acc{}
		}
		return m[k]
	}
	rs, err := s.store.UsageReadings(ctx, "", max(fromMS-domain.EnergySnapMS, 1), min(toMS, nowMS)+domain.EnergySnapMS)
	if err != nil {
		return nil, err
	}
	series := map[string]domain.EnergySeries{}
	for _, r := range rs {
		series[r.Machine] = append(series[r.Machine], r)
	}
	owners, kinds := map[string]*UsageGroup{}, map[string]*UsageGroup{}
	group := func(m map[string]*UsageGroup, name string) *UsageGroup {
		if m[name] == nil {
			m[name] = &UsageGroup{Name: name}
		}
		return m[name]
	}
	// groupMS and groupEnergy are exact sums kept as integers and added at the end
	type gsum struct {
		busy, main, bg, approx, unknown int64
		uj                              float64
		known, partial                  bool
	}
	osum, ksum := map[string]*gsum{}, map[string]*gsum{}
	gs := func(m map[string]*gsum, name string) *gsum {
		if m[name] == nil {
			m[name] = &gsum{}
		}
		return m[name]
	}
	for _, iv := range ivs {
		ivEnd := nowMS
		if iv.EndMS != nil {
			ivEnd = *iv.EndMS
		}
		a, b := max(iv.StartMS, fromMS), min(ivEnd, end)
		if b <= a {
			continue
		}
		lane := iv.Lane
		// the days the piece covers
		i := sort.Search(len(days), func(i int) bool { return days[i].end > a })
		for ; i < len(days) && days[i].start < b; i++ {
			ms := min(b, days[i].end) - max(a, days[i].start)
			get(dayAcc, key{iv.Machine, lane, i}).add(iv.Kind, ms, iv.Approx)
			get(weekAcc, key{iv.Machine, lane, days[i].week}).add(iv.Kind, ms, iv.Approx)
		}
		get(totAcc, key{iv.Machine, lane, 0}).add(iv.Kind, b-a, iv.Approx)
		if domain.ClassOf(iv.Kind) != domain.UsageBusy {
			continue
		}
		on, kn := iv.Owner, iv.JobKind
		if iv.JobID == "" {
			on, kn = UsageOverhead, UsageOverhead
		} else if kn == "" {
			kn = domain.KindOther
		}
		if on == "" {
			on = "(none)"
		}
		var res domain.EnergyResult
		if lane == domain.UsageMainLane {
			if a == iv.StartMS && b == ivEnd && iv.EndMS != nil {
				res = series[iv.Machine].Interval(a, b)
			} else {
				res = series[iv.Machine].Between(a, b) // cut at the range's edge or still open
			}
		}
		for _, g := range []*gsum{gs(osum, on), gs(ksum, kn)} {
			g.busy += b - a
			if lane == domain.UsageMainLane {
				g.main += b - a
				if res.Known {
					g.uj += float64(res.UJ)
					g.known = true
					g.partial = g.partial || res.Partial
				} else {
					g.unknown += b - a
				}
			} else {
				g.bg += b - a
			}
			if iv.Approx {
				g.approx += b - a
			}
		}
	}
	fill := func(m map[string]*UsageGroup, sums map[string]*gsum) []UsageGroup {
		var out []UsageGroup
		for name, g := range sums {
			ug := group(m, name)
			ug.BusyS, ug.MainS, ug.BackgroundS, ug.ApproxS, ug.EnergyUnknownS = secs(g.busy), secs(g.main), secs(g.bg), secs(g.approx), secs(g.unknown)
			if g.known {
				wh := domain.WattHours(g.uj)
				ug.EnergyWh, ug.EnergyPartial = &wh, g.partial
			}
			out = append(out, *ug)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].BusyS != out[j].BusyS {
				return out[i].BusyS > out[j].BusyS
			}
			return out[i].Name < out[j].Name
		})
		return out
	}
	// wall: a period's length up to now, times the lane's slots
	wall := func(p period, slots int) int64 {
		return max(min(p.end, end)-p.start, 0) * int64(slots)
	}
	lanes := func(m map[key]*acc, idx int, p period) []UsageLaneStat {
		var out []UsageLaneStat
		for _, mc := range names {
			for _, ln := range []string{domain.UsageMainLane, domain.LaneBackground, domain.LaneBuild} {
				slots := 1
				switch ln {
				case domain.LaneBackground:
					slots = slotsOf(mc)
				case domain.LaneBuild:
					if slots = buildSlotsOf(mc); slots == 0 {
						continue // no builds here: no build lane in the report
					}
				}
				a := m[key{mc, ln, idx}]
				if a == nil {
					a = &acc{}
				}
				out = append(out, a.stat(mc, ln, slots, wall(p, slots)))
			}
		}
		return out
	}
	energy := func(p period) []UsageEnergy {
		var out []UsageEnergy
		for _, mc := range names {
			sr := series[mc]
			if len(sr) == 0 {
				continue
			}
			e := UsageEnergy{Machine: mc}
			pe := min(p.end, end)
			if pe > sr[len(sr)-1].AtMS { // the period is not over, or the readings stopped
				pe = sr[len(sr)-1].AtMS
				e.Partial = true
			}
			if pe > p.start {
				if r := sr.Between(p.start, pe); r.Known {
					wh := r.Wh()
					e.Wh, e.Partial = &wh, e.Partial || r.Partial
				}
			}
			out = append(out, e)
		}
		return out
	}
	date := func(ms int64) string { return time.UnixMilli(ms).In(loc).Format("2006-01-02") }
	out := &UsageSummary{Timezone: loc.String(), From: time.UnixMilli(fromMS).In(loc).Format(usageTimeFormat),
		To: time.UnixMilli(toMS).In(loc).Format(usageTimeFormat), Now: now.In(loc).Format(usageTimeFormat), Machines: names,
		Days: []UsagePeriod{}, Weeks: []UsagePeriod{}}
	for i, p := range days {
		out.Days = append(out.Days, UsagePeriod{Start: date(p.start), End: date(p.end - 1), Lanes: lanes(dayAcc, i, p), Energy: energy(p)})
	}
	for i, p := range weeks {
		out.Weeks = append(out.Weeks, UsagePeriod{Start: date(p.start), End: date(p.end - 1), Lanes: lanes(weekAcc, i, p), Energy: energy(p)})
	}
	all := period{start: fromMS, end: toMS}
	out.Total = lanes(totAcc, 0, all)
	out.Energy = energy(all)
	out.ByOwner, out.ByKind = fill(owners, osum), fill(kinds, ksum)
	if out.ByOwner == nil {
		out.ByOwner = []UsageGroup{}
	}
	if out.ByKind == nil {
		out.ByKind = []UsageGroup{}
	}
	return out, nil
}

// UsageSummaryCSVColumns is the header of WriteUsageSummaryCSV. Every row has a table (day,
// week, total, owner or kind) and fills the columns that table has: the period tables have
// start, end, machine, lane, slots and the seconds (a row with lane "machine" carries the
// machine's energy of the period alone); owner and kind rows have name and their own columns.
var UsageSummaryCSVColumns = []string{"table", "start", "end", "machine", "lane", "slots", "name", "wall_s", "busy_s", "paused_hold_s", "wait_resource_s",
	"idle_s", "idle_empty_s", "idle_paused_s", "idle_halted_s", "idle_reserved_s", "idle_unknown_s", "down_s", "unrecorded_s",
	"approx_busy_s", "approx_idle_s", "approx_down_s", "utilization", "utilization_active", "main_s", "background_s",
	"energy_wh", "energy_partial", "energy_unknown_s"}

// WriteUsageSummaryCSV writes the summary as one CSV (see UsageSummaryCSVColumns).
func WriteUsageSummaryCSV(w io.Writer, sum *UsageSummary) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(UsageSummaryCSVColumns); err != nil {
		return err
	}
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }
	p := func(v *float64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatFloat(*v, 'f', 6, 64)
	}
	row := func(m map[string]string) error {
		rec := make([]string, len(UsageSummaryCSVColumns))
		for i, c := range UsageSummaryCSVColumns {
			rec[i] = m[c]
		}
		return cw.Write(rec)
	}
	period := func(table, start, end string, lanes []UsageLaneStat, energy []UsageEnergy) error {
		for _, l := range lanes {
			m := map[string]string{"table": table, "start": start, "end": end, "machine": l.Machine, "lane": l.Lane, "slots": strconv.Itoa(l.Slots),
				"wall_s": f(l.WallS), "busy_s": f(l.BusyS), "paused_hold_s": f(l.PausedHoldS), "wait_resource_s": f(l.WaitResourceS),
				"idle_s": f(l.IdleS), "down_s": f(l.DownS), "unrecorded_s": f(l.UnrecordedS), "approx_busy_s": f(l.ApproxBusyS),
				"approx_idle_s": f(l.ApproxIdleS), "approx_down_s": f(l.ApproxDownS), "utilization": p(l.Utilization), "utilization_active": p(l.UtilizationActive)}
			for _, k := range []string{domain.UsageIdleEmpty, domain.UsageIdlePaused, domain.UsageIdleHalted, domain.UsageIdleReserved, domain.UsageIdleUnknown} {
				m[k+"_s"] = f(l.IdleByReason[k])
			}
			if err := row(m); err != nil {
				return err
			}
		}
		for _, e := range energy {
			if err := row(map[string]string{"table": table, "start": start, "end": end, "machine": e.Machine, "lane": "machine",
				"energy_wh": p(e.Wh), "energy_partial": strconv.FormatBool(e.Partial)}); err != nil {
				return err
			}
		}
		return nil
	}
	for _, d := range sum.Days {
		if err := period("day", d.Start, d.End, d.Lanes, d.Energy); err != nil {
			return err
		}
	}
	for _, d := range sum.Weeks {
		if err := period("week", d.Start, d.End, d.Lanes, d.Energy); err != nil {
			return err
		}
	}
	if err := period("total", sum.From, sum.To, sum.Total, sum.Energy); err != nil {
		return err
	}
	for _, tg := range []struct {
		table  string
		groups []UsageGroup
	}{{"owner", sum.ByOwner}, {"kind", sum.ByKind}} {
		table := tg.table
		for _, g := range tg.groups {
			if err := row(map[string]string{"table": table, "name": g.Name, "busy_s": f(g.BusyS), "main_s": f(g.MainS), "background_s": f(g.BackgroundS),
				"approx_busy_s": f(g.ApproxS), "energy_wh": p(g.EnergyWh), "energy_partial": strconv.FormatBool(g.EnergyPartial), "energy_unknown_s": f(g.EnergyUnknownS)}); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}
