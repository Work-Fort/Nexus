package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "nexus/internal/client"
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
	fl.StringVar(&f.machine, "machine", "", "only this machine")
	fl.BoolVar(&f.asJSON, "json", false, "print JSON")
	fl.BoolVar(&f.asCSV, "csv", false, "print CSV, with a header line")
}

func usageCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{Use: "usage", Short: "The machine-hours ledger: how the machine's time was used",
		Long: "The ledger records every interval during which each lane of the machine was busy, idle (with the reason) or not watched by the daemon, in the database as it happens. `usage intervals` prints the raw intervals."}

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
	return root
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
