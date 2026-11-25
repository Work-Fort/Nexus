package service

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"time"

	"nexus/internal/domain"
)

// UsageQuery selects ledger intervals: those that overlap [From, To). A date (2026-03-01)
// is midnight in the configured zone, and as To it ends that day; a full RFC 3339 time is
// that instant. An empty From or To is no bound. Slot is the background slot (nil: any).
type UsageQuery struct {
	From, To string
	Machine  string
	Lane     string
	Slot     *int
	Limit    int
	Offset   int
}

// UsageRow is one interval as the export shows it: the stored fields, the class (busy,
// idle or down), the times in UTC and in the configured zone, and the length in seconds
// (absent while the interval is open).
type UsageRow struct {
	ID           int64    `json:"id"`
	Machine      string   `json:"machine"`
	Lane         string   `json:"lane"`
	Slot         int      `json:"slot"`
	Class        string   `json:"class"`
	Kind         string   `json:"kind"`
	JobID        string   `json:"job_id"`
	Owner        string   `json:"owner"`
	Step         string   `json:"step"`
	Tool         string   `json:"tool"`
	JobKind      string   `json:"job_kind"`
	KindSource   string   `json:"kind_source"`
	ServerKind   string   `json:"server_kind"`
	ServerDetail string   `json:"server_detail"`
	StartUTC     string   `json:"start_utc"`
	EndUTC       string   `json:"end_utc"`
	StartLocal   string   `json:"start_local"`
	EndLocal     string   `json:"end_local"`
	Seconds      *float64 `json:"seconds"`
	Open         bool     `json:"open"`
	Source       string   `json:"source"`
	Approx       bool     `json:"approx"`
	ApproxReason string   `json:"approx_reason"`
}

// UsageExport is the answer to a UsageQuery.
type UsageExport struct {
	Timezone   string     `json:"timezone"`
	Intervals  []UsageRow `json:"intervals"`
	NextOffset *int       `json:"next_offset,omitempty"`
}

const usageTimeFormat = "2006-01-02T15:04:05.000Z07:00"

// ParseUsageTime reads a date or an RFC 3339 time. A date is midnight in loc; as the end of
// a range (end) it is the midnight that ends that day.
func ParseUsageTime(s string, loc *time.Location, end bool) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, loc); err == nil {
		if end {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
		}
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is not a date (2026-03-01) or an RFC 3339 time", s)
}

// UsageRange turns the query's From and To into milliseconds (0: no bound).
func (c UsageConfig) usageRange(from, to string) (fromMS, toMS int64, err error) {
	var problems []string
	loc := c.location()
	if from != "" {
		if t, e := ParseUsageTime(from, loc, false); e != nil {
			problems = append(problems, "from: "+e.Error())
		} else {
			fromMS = t.UnixMilli()
		}
	}
	if to != "" {
		if t, e := ParseUsageTime(to, loc, true); e != nil {
			problems = append(problems, "to: "+e.Error())
		} else {
			toMS = t.UnixMilli()
		}
	}
	if len(problems) == 0 && fromMS > 0 && toMS > 0 && toMS <= fromMS {
		problems = append(problems, "to: must be after from")
	}
	if len(problems) > 0 {
		return 0, 0, &domain.ValidationError{Problems: problems}
	}
	return fromMS, toMS, nil
}

func (c UsageConfig) row(iv domain.UsageInterval) UsageRow {
	loc := c.location()
	r := UsageRow{ID: iv.ID, Machine: iv.Machine, Lane: iv.Lane, Slot: iv.Slot, Class: string(domain.ClassOf(iv.Kind)), Kind: iv.Kind,
		JobID: iv.JobID, Owner: iv.Owner, Step: iv.Step, Tool: iv.Tool, JobKind: iv.JobKind, KindSource: iv.KindSource,
		ServerKind: iv.ServerKind, ServerDetail: iv.ServerDetail, Open: iv.EndMS == nil, Source: iv.Source, Approx: iv.Approx, ApproxReason: iv.ApproxReason}
	start := time.UnixMilli(iv.StartMS)
	r.StartUTC, r.StartLocal = start.UTC().Format(usageTimeFormat), start.In(loc).Format(usageTimeFormat)
	if iv.EndMS != nil {
		end := time.UnixMilli(*iv.EndMS)
		r.EndUTC, r.EndLocal = end.UTC().Format(usageTimeFormat), end.In(loc).Format(usageTimeFormat)
		s := float64(*iv.EndMS-iv.StartMS) / 1000
		r.Seconds = &s
	}
	return r
}

// UsageIntervals lists the ledger's intervals for the query, one row per interval as stored:
// the export is raw, nothing is clipped to the range or summed.
func (s *Service) UsageIntervals(ctx context.Context, q UsageQuery) (*UsageExport, error) {
	fromMS, toMS, err := s.cfg.Usage.usageRange(q.From, q.To)
	if err != nil {
		return nil, err
	}
	var problems []string
	if q.Lane != "" && q.Lane != domain.UsageMainLane && q.Lane != domain.LaneBackground {
		problems = append(problems, `lane: "main" or "background"`)
	}
	if q.Limit < 0 || q.Offset < 0 {
		problems = append(problems, "limit and offset: not negative")
	}
	if len(problems) > 0 {
		return nil, &domain.ValidationError{Problems: problems}
	}
	f := domain.UsageFilter{Machine: q.Machine, Lane: q.Lane, Slot: -1, FromMS: fromMS, ToMS: toMS, Offset: q.Offset}
	if q.Slot != nil {
		f.Slot = *q.Slot
	}
	if q.Limit > 0 {
		f.Limit = q.Limit + 1 // one more says whether there is a next page
	}
	ivs, err := s.store.UsageList(ctx, f)
	if err != nil {
		return nil, err
	}
	out := &UsageExport{Timezone: s.cfg.Usage.location().String(), Intervals: make([]UsageRow, 0, len(ivs))}
	if q.Limit > 0 && len(ivs) > q.Limit {
		ivs = ivs[:q.Limit]
		next := q.Offset + q.Limit
		out.NextOffset = &next
	}
	for _, iv := range ivs {
		out.Intervals = append(out.Intervals, s.cfg.Usage.row(iv))
	}
	return out, nil
}

// UsageCSVColumns are the columns of the export, in order.
var UsageCSVColumns = []string{"id", "machine", "lane", "slot", "class", "kind", "job_id", "owner", "step", "tool", "job_kind", "kind_source",
	"server_kind", "server_detail", "start_utc", "end_utc", "start_local", "end_local", "seconds", "source", "approx", "approx_reason"}

// WriteUsageCSV writes the rows as CSV with a header line. An open interval has empty end
// and seconds fields.
func WriteUsageCSV(w io.Writer, rows []UsageRow) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(UsageCSVColumns); err != nil {
		return err
	}
	for _, r := range rows {
		seconds := ""
		if r.Seconds != nil {
			seconds = strconv.FormatFloat(*r.Seconds, 'f', 3, 64)
		}
		if err := cw.Write([]string{strconv.FormatInt(r.ID, 10), r.Machine, r.Lane, strconv.Itoa(r.Slot), r.Class, r.Kind, r.JobID, r.Owner, r.Step, r.Tool,
			r.JobKind, r.KindSource, r.ServerKind, r.ServerDetail, r.StartUTC, r.EndUTC, r.StartLocal, r.EndLocal, seconds, r.Source,
			strconv.FormatBool(r.Approx), r.ApproxReason}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
