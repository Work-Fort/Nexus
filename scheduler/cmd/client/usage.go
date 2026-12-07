package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// usageRow is one interval of the ledger as the daemon's export gives it.
type usageRow struct {
	ID            int64    `json:"id"`
	Machine       string   `json:"machine"`
	Lane          string   `json:"lane"`
	Slot          int      `json:"slot"`
	Class         string   `json:"class"`
	Kind          string   `json:"kind"`
	JobID         string   `json:"job_id"`
	Owner         string   `json:"owner"`
	Step          string   `json:"step"`
	JobKind       string   `json:"job_kind"`
	StartLocal    string   `json:"start_local"`
	EndLocal      string   `json:"end_local"`
	Seconds       *float64 `json:"seconds"`
	EnergyWh      *float64 `json:"energy_wh"`
	EnergyPartial bool     `json:"energy_partial"`
	Open          bool     `json:"open"`
	Source        string   `json:"source"`
	Approx        bool     `json:"approx"`
	ApproxReason  string   `json:"approx_reason"`
}

type usageFlags struct {
	from, to, machine, lane string
	slot                    int
	limit, offset           int
	asJSON, asCSV           bool
}

func (f *usageFlags) query(format string) url.Values {
	q := url.Values{"format": {format}}
	for k, v := range map[string]string{"from": f.from, "to": f.to, "machine": f.machine, "lane": f.lane} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if f.slot >= 0 {
		q.Set("slot", strconv.Itoa(f.slot))
	}
	if f.limit > 0 {
		q.Set("limit", strconv.Itoa(f.limit))
	}
	if f.offset > 0 {
		q.Set("offset", strconv.Itoa(f.offset))
	}
	return q
}

func (f *usageFlags) addTo(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.from, "from", "", "start: a date (midnight in the daemon's usage timezone) or an RFC 3339 time (default: the beginning)")
	fl.StringVar(&f.to, "to", "", "end: a date (that whole day is included) or an RFC 3339 time (default: now and later)")
	fl.StringVar(&f.machine, "ledger-machine", "", "only rows recorded under this machine name (pick the daemon with --machine)")
	fl.BoolVar(&f.asJSON, "json", false, "print JSON")
	fl.BoolVar(&f.asCSV, "csv", false, "print CSV, with a header line")
}

func usageCmd(c func() *api.Client, fleet func() ([]api.Machine, bool)) *cobra.Command {
	root := &cobra.Command{Use: "usage", Short: "The machine-hours ledger: how the machine's time was used",
		Long: "The ledger records every interval during which each lane of the machine was busy, idle (with the reason) or not watched by the daemon, in the database as it happens. `usage intervals` prints the raw intervals."}

	var sf usageFlags
	root.Args = cobra.NoArgs
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		if sf.asJSON && sf.asCSV {
			return errors.New("choose one of --json and --csv")
		}
		format := "json"
		if sf.asCSV {
			format = "csv"
		}
		q := url.Values{"format": {format}}
		for k, v := range map[string]string{"from": sf.from, "to": sf.to, "machine": sf.machine} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if ms, all := fleet(); all {
			return fleetUsage(cmd, ms, q.Encode(), sf.asJSON, sf.asCSV)
		}
		b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/usage?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		switch {
		case sf.asCSV:
			_, _ = out.Write(b)
			return nil
		case sf.asJSON:
			printJSON(out, b)
			return nil
		}
		return printUsageSummary(out, b)
	}
	root.Long += "\n\nWithout a subcommand it prints the report of --from..--to (default: the last seven days): per day and lane the hours busy, idle and down, the hours no interval covers, and the utilization, then busy hours by owner and by job kind and the machine's energy. A ~ marks a figure that rests on approximate intervals or readings. --csv and --json print every number in seconds."
	sf.addTo(root)

	iv := usageFlags{slot: -1}
	intervals := &cobra.Command{Use: "intervals", Short: "The recorded intervals, one row each", Args: cobra.NoArgs,
		Long: `Print the ledger's intervals that overlap --from..--to, one row per interval, as recorded (rows are not clipped to the range). Columns of --csv and --json: id, machine, lane, slot, class (busy, idle, down), kind, job_id, owner, step, tool, job_kind, kind_source, server_kind, server_detail, start_utc, end_utc, start_local, end_local, seconds, source (live, recovered or backfill) and approx (1 when the interval is approximate; approx_reason says why).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if iv.asJSON && iv.asCSV {
				return errors.New("choose one of --json and --csv")
			}
			format := "json"
			if iv.asCSV {
				format = "csv"
			}
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/usage/intervals?"+iv.query(format).Encode(), nil)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case iv.asCSV:
				_, _ = out.Write(b)
				return nil
			case iv.asJSON:
				printJSON(out, b)
				return nil
			}
			var ex struct {
				Timezone   string     `json:"timezone"`
				Intervals  []usageRow `json:"intervals"`
				NextOffset *int       `json:"next_offset"`
			}
			if err := json.Unmarshal(b, &ex); err != nil {
				return fmt.Errorf("usage: the answer is not understood: %w", err)
			}
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "MACHINE\tLANE\tKIND\tJOB\tOWNER\tSTEP\tJOB KIND\tSTART (%s)\tEND\tSECONDS\tWH\tSOURCE\n", ex.Timezone)
			for _, r := range ex.Intervals {
				lane := r.Lane
				if r.Lane != "main" {
					lane += "/" + strconv.Itoa(r.Slot)
				}
				end, secs := "(open)", ""
				if !r.Open {
					end = r.EndLocal
				}
				if r.Seconds != nil {
					secs = strconv.FormatFloat(*r.Seconds, 'f', 1, 64)
				}
				wh := ""
				if r.EnergyWh != nil {
					wh = strconv.FormatFloat(*r.EnergyWh, 'f', 3, 64)
					if r.EnergyPartial {
						wh += "~"
					}
				}
				source := r.Source
				if r.Approx {
					source += " (approximate)"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Machine, lane, r.Kind, dash(r.JobID), dash(r.Owner), dash(r.Step), dash(r.JobKind),
					strings.Replace(r.StartLocal, "T", " ", 1), strings.Replace(end, "T", " ", 1), secs, wh, source)
			}
			_ = tw.Flush()
			if ex.NextOffset != nil {
				_, _ = fmt.Fprintf(out, "(more rows: use --offset %d)\n", *ex.NextOffset)
			}
			return nil
		}}
	iv.addTo(intervals)
	intervals.Flags().StringVar(&iv.lane, "lane", "", "only this lane: main or background")
	intervals.Flags().IntVar(&iv.slot, "slot", -1, "only this background slot")
	intervals.Flags().IntVar(&iv.limit, "limit", 0, "at most this many rows (0: all)")
	intervals.Flags().IntVar(&iv.offset, "offset", 0, "rows to skip")
	root.AddCommand(intervals)

	var backfillJSON bool
	backfill := &cobra.Command{Use: "backfill", Short: "Rebuild the ledger's history from the job records", Args: cobra.NoArgs,
		Long: `Rebuild the ledger's history, from before it was kept, out of the job records. Every row it writes is approximate (source backfill) and says why. A job record has the job's start and end, each step's last start and end, the install time, the waits for resources and, for a job paused now, when it was paused: what no record shows (pauses of jobs that went on, the time between jobs, whether the daemon was running) is idle_unknown, never busy. Where two records claim the same time the shorter wins. Rows of any other source are never changed, each lane is filled only up to its first live row, and the result is checked to tile before it is kept. Safe to run again: it replaces its own rows. The daemon runs it once by itself, the first time it starts with a ledger.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/usage/backfill", nil)
			if err != nil {
				return err
			}
			if backfillJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var rep struct {
				Machine string `json:"machine"`
				Jobs    int    `json:"jobs"`
				Rows    int    `json:"rows"`
				Lanes   []struct {
					Lane         string  `json:"lane"`
					Slot         int     `json:"slot"`
					Rows         int     `json:"rows"`
					Jobs         int     `json:"jobs"`
					FromUTC      string  `json:"from_utc"`
					ToUTC        string  `json:"to_utc"`
					BusyS        float64 `json:"busy_s"`
					IdleUnknownS float64 `json:"idle_unknown_s"`
				} `json:"lanes"`
				Skipped []string `json:"skipped"`
			}
			if err := json.Unmarshal(b, &rep); err != nil {
				return fmt.Errorf("usage: the answer is not understood: %w", err)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Rebuilt %d approximate rows from %d jobs.\n", rep.Rows, rep.Jobs)
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "LANE\tROWS\tJOBS\tFROM (UTC)\tTO\tBUSY H\tUNKNOWN H")
			for _, l := range rep.Lanes {
				lane := l.Lane
				if l.Lane != "main" {
					lane += "/" + strconv.Itoa(l.Slot)
				}
				_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%.2f\t%.2f\n", lane, l.Rows, l.Jobs, l.FromUTC, l.ToUTC, l.BusyS/3600, l.IdleUnknownS/3600)
			}
			_ = tw.Flush()
			for _, s := range rep.Skipped {
				_, _ = fmt.Fprintf(out, "skipped %s\n", s)
			}
			return nil
		}}
	backfill.Flags().BoolVar(&backfillJSON, "json", false, "print JSON")
	root.AddCommand(backfill)
	return root
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

type summaryLane struct {
	Machine           string   `json:"machine"`
	Lane              string   `json:"lane"`
	Slots             int      `json:"slots"`
	WallS             float64  `json:"wall_s"`
	BusyS             float64  `json:"busy_s"`
	IdleS             float64  `json:"idle_s"`
	DownS             float64  `json:"down_s"`
	UnrecordedS       float64  `json:"unrecorded_s"`
	ApproxBusyS       float64  `json:"approx_busy_s"`
	ApproxIdleS       float64  `json:"approx_idle_s"`
	ApproxDownS       float64  `json:"approx_down_s"`
	Utilization       *float64 `json:"utilization"`
	UtilizationActive *float64 `json:"utilization_active"`
}

type summaryEnergy struct {
	Machine string   `json:"machine"`
	Wh      *float64 `json:"wh"`
	Partial bool     `json:"partial"`
}

type summaryGroup struct {
	Name           string   `json:"name"`
	BusyS          float64  `json:"busy_s"`
	MainS          float64  `json:"main_s"`
	BackgroundS    float64  `json:"background_s"`
	ApproxS        float64  `json:"approx_s"`
	EnergyWh       *float64 `json:"energy_wh"`
	EnergyPartial  bool     `json:"energy_partial"`
	EnergyUnknownS float64  `json:"energy_unknown_s"`
}

type summaryPeriod struct {
	Start  string          `json:"start"`
	End    string          `json:"end"`
	Lanes  []summaryLane   `json:"lanes"`
	Energy []summaryEnergy `json:"energy"`
}

func hours(s float64, approx float64) string {
	h := strconv.FormatFloat(s/3600, 'f', 2, 64)
	if approx > 0 {
		h += "~"
	}
	return h
}

func percent(p *float64) string {
	if p == nil {
		return "-"
	}
	return strconv.FormatFloat(*p*100, 'f', 1, 64) + "%"
}

func energyText(es []summaryEnergy, machine string) string {
	for _, e := range es {
		if e.Machine == machine {
			if e.Wh == nil {
				return "-"
			}
			t := strconv.FormatFloat(*e.Wh/1000, 'f', 3, 64)
			if e.Partial {
				t += "~"
			}
			return t
		}
	}
	return "-"
}

func printUsageSummary(out io.Writer, b []byte) error {
	var sum struct {
		Timezone string          `json:"timezone"`
		From     string          `json:"from"`
		To       string          `json:"to"`
		Days     []summaryPeriod `json:"days"`
		Total    []summaryLane   `json:"total"`
		Energy   []summaryEnergy `json:"energy"`
		ByOwner  []summaryGroup  `json:"by_owner"`
		ByKind   []summaryGroup  `json:"by_kind"`
	}
	if err := json.Unmarshal(b, &sum); err != nil {
		return fmt.Errorf("usage: the answer is not understood: %w", err)
	}
	_, _ = fmt.Fprintf(out, "Machine hours, %s to %s (%s). Hours; ~ rests on approximate records or readings.\n\n",
		strings.Replace(sum.From, "T", " ", 1), strings.Replace(sum.To, "T", " ", 1), sum.Timezone)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "DAY\tMACHINE\tLANE\tBUSY\tIDLE\tDOWN\tUNRECORDED\tUTILIZATION\tOF WATCHED\tKWH")
	line := func(day string, l summaryLane, kwh string) {
		lane := l.Lane
		if l.Slots > 1 {
			lane += "x" + strconv.Itoa(l.Slots)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", day, l.Machine, lane, hours(l.BusyS, l.ApproxBusyS), hours(l.IdleS, l.ApproxIdleS),
			hours(l.DownS, l.ApproxDownS), hours(l.UnrecordedS, 0), percent(l.Utilization), percent(l.UtilizationActive), kwh)
	}
	for _, d := range sum.Days {
		for _, l := range d.Lanes {
			kwh := "-"
			if l.Lane == "main" {
				kwh = energyText(d.Energy, l.Machine)
			}
			line(d.Start, l, kwh)
		}
	}
	for _, l := range sum.Total {
		kwh := "-"
		if l.Lane == "main" {
			kwh = energyText(sum.Energy, l.Machine)
		}
		line("TOTAL", l, kwh)
	}
	_ = tw.Flush()
	group := func(title string, gs []summaryGroup) {
		if len(gs) == 0 {
			return
		}
		_, _ = fmt.Fprintf(out, "\nBusy hours by %s\n", title)
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "NAME\tBUSY\tMAIN\tBACKGROUND\tAPPROXIMATE\tMAIN KWH")
		for _, g := range gs {
			kwh := "-"
			if g.EnergyWh != nil {
				kwh = strconv.FormatFloat(*g.EnergyWh/1000, 'f', 3, 64)
				if g.EnergyPartial || g.EnergyUnknownS > 0 {
					kwh += "~"
				}
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", g.Name, hours(g.BusyS, 0), hours(g.MainS, 0), hours(g.BackgroundS, 0), hours(g.ApproxS, 0), kwh)
		}
		_ = tw.Flush()
	}
	group("owner", sum.ByOwner)
	group("job kind", sum.ByKind)
	return nil
}
