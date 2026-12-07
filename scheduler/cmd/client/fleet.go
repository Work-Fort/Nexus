package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// fleetWait is how long each machine gets to answer a call fanned out over all of them. A
// machine that is down shows up as a row after this, never as a failure of the verb.
const fleetWait = 8 * time.Second

func tw(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

// downRow writes the row of a machine that did not answer: DOWN in the second column and
// the reason in the last, so a long reason does not widen the table.
func downRow(w io.Writer, name string, cols int, err error) {
	row := make([]string, cols)
	row[0], row[1], row[cols-1] = name, "DOWN", api.Down(err)
	_, _ = fmt.Fprintln(w, strings.Join(row, "\t"))
}

// failedAll is the one case where the verb itself fails: no machine answered.
func failedAll(res []api.Result) error {
	for _, r := range res {
		if r.Err == nil {
			return nil
		}
	}
	return errors.New("no machine answered")
}

// fleetJSON prints {"machines": [{"machine": NAME, "error": TEXT} or {"machine": NAME, "<key>": ANSWER}]}.
func fleetJSON(out io.Writer, key string, res []api.Result) {
	rows := make([]map[string]any, 0, len(res))
	for _, r := range res {
		row := map[string]any{"machine": r.Machine.Name}
		if r.Err != nil {
			row["error"] = api.Down(r.Err)
		} else {
			row[key] = json.RawMessage(r.Body)
		}
		rows = append(rows, row)
	}
	b, _ := json.MarshalIndent(map[string]any{"machines": rows}, "", "  ")
	_, _ = fmt.Fprintln(out, string(b))
}

func fleetList(cmd *cobra.Command, ms []api.Machine, path string, asJSON bool) error {
	res := api.FanOut(cmd.Context(), ms, path, fleetWait)
	out := cmd.OutOrStdout()
	if asJSON {
		fleetJSON(out, "jobs", res)
		return failedAll(res)
	}
	t := tw(out)
	_, _ = fmt.Fprintln(t, "MACHINE\tSTATE\tPRI\tID\tOWNER\tSERVER\tLANE\tSTEPS\tWHEN (UTC)\tERROR\tWAITING FOR")
	for _, r := range res {
		if r.Err != nil {
			downRow(t, r.Machine.Name, 11, r.Err)
			continue
		}
		var page struct {
			Jobs []struct {
				ID          string       `json:"id"`
				Owner       string       `json:"owner"`
				Priority    int          `json:"priority"`
				State       string       `json:"state"`
				Error       string       `json:"error"`
				Server      string       `json:"server"`
				Lane        string       `json:"lane"`
				Steps       int          `json:"steps"`
				StepsDone   int          `json:"steps_done"`
				SubmittedAt time.Time    `json:"submitted_at"`
				StartedAt   *time.Time   `json:"started_at"`
				FinishedAt  *time.Time   `json:"finished_at"`
				WaitingFor  string       `json:"waiting_for"`
				Lease       string       `json:"lease"`
				Worker      *workerBrief `json:"worker"`
			} `json:"jobs"`
		}
		if err := json.Unmarshal(r.Body, &page); err != nil {
			downRow(t, r.Machine.Name, 11, errors.New("the answer is not understood"))
			continue
		}
		if len(page.Jobs) == 0 {
			row := make([]string, 11)
			row[0], row[1] = r.Machine.Name, "(no jobs)"
			_, _ = fmt.Fprintln(t, strings.Join(row, "\t"))
		}
		for _, j := range page.Jobs {
			when := j.SubmittedAt
			if j.StartedAt != nil {
				when = *j.StartedAt
			}
			if j.FinishedAt != nil {
				when = *j.FinishedAt
			}
			lane := "main"
			if j.Lane != "" {
				lane = j.Lane
			}
			_, _ = fmt.Fprintf(t, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\t%s\n", r.Machine.Name, j.State, j.Priority, j.ID, j.Owner, j.Server, lane,
				j.StepsDone, j.Steps, when.UTC().Format("2006-01-02 15:04:05"), j.Error, waitingColumn(j.WaitingFor, j.Lease, j.Worker))
		}
	}
	_ = t.Flush()
	return failedAll(res)
}

func fleetStatus(cmd *cobra.Command, ms []api.Machine) error {
	res := api.FanOut(cmd.Context(), ms, "/v1/queue", fleetWait)
	out := cmd.OutOrStdout()
	if flagJSON(cmd) {
		fleetJSON(out, "queue", res)
		return failedAll(res)
	}
	t := tw(out)
	_, _ = fmt.Fprintln(t, "MACHINE\tSTATE\tRUNNING\tPENDING\tSERVER\tVERSION\tRESERVED FOR")
	for _, r := range res {
		if r.Err != nil {
			downRow(t, r.Machine.Name, 7, r.Err)
			continue
		}
		var q struct {
			domain.QueueState
			Reservation *domain.Reservation `json:"reservation"`
		}
		if err := json.Unmarshal(r.Body, &q); err != nil {
			downRow(t, r.Machine.Name, 7, errors.New("the answer is not understood"))
			continue
		}
		state, now := api.QueueSummary(q.QueueState)
		server := q.Installed
		if q.Engine != nil {
			server = "engine"
		} else if q.ServerStopped {
			server = "stopped"
		}
		reserved := ""
		if q.Reservation != nil {
			reserved = q.Reservation.Owner
		}
		_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Machine.Name, state, now, strconv.Itoa(q.Counts["pending"]), server, q.Version, reserved)
	}
	_ = t.Flush()
	return failedAll(res)
}

func flagJSON(cmd *cobra.Command) bool {
	f := cmd.Flags().Lookup("json")
	return f != nil && f.Value.String() == "true"
}

func fleetResources(cmd *cobra.Command, ms []api.Machine, asJSON bool) error {
	res := api.FanOut(cmd.Context(), ms, "/v1/resources", fleetWait)
	out := cmd.OutOrStdout()
	if asJSON {
		fleetJSON(out, "resources", res)
		return failedAll(res)
	}
	t := tw(out)
	_, _ = fmt.Fprintln(t, "MACHINE\tRESOURCE\tSTATE\tLAST CHECK\tWAITING JOBS")
	for _, r := range res {
		if r.Err != nil {
			downRow(t, r.Machine.Name, 5, r.Err)
			continue
		}
		var list []domain.ResourceStatus
		if err := json.Unmarshal(r.Body, &list); err != nil {
			downRow(t, r.Machine.Name, 5, errors.New("the answer is not understood"))
			continue
		}
		if len(list) == 0 {
			_, _ = fmt.Fprintf(t, "%s\t(none configured)\t\t\t\n", r.Machine.Name)
		}
		for _, s := range list {
			_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%d\n", r.Machine.Name, s.Name, strings.ReplaceAll(s.State, "_", " "), runText(s.LastCheck), len(s.Waiting))
		}
	}
	_ = t.Flush()
	return failedAll(res)
}

func fleetUsage(cmd *cobra.Command, ms []api.Machine, query string, asJSON, asCSV bool) error {
	res := api.FanOut(cmd.Context(), ms, "/v1/usage?"+query, fleetWait)
	out := cmd.OutOrStdout()
	switch {
	case asCSV:
		// each daemon's CSV has a machine column of its own; keep the first header only
		header := true
		for _, r := range res {
			if r.Err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: DOWN: %s\n", r.Machine.Name, api.Down(r.Err))
				continue
			}
			text := string(r.Body)
			if !header {
				_, text, _ = strings.Cut(text, "\n")
			}
			header = false
			_, _ = io.WriteString(out, text)
		}
		return failedAll(res)
	case asJSON:
		fleetJSON(out, "usage", res)
		return failedAll(res)
	}
	for i, r := range res {
		if i > 0 {
			_, _ = fmt.Fprintln(out)
		}
		if r.Err != nil {
			_, _ = fmt.Fprintf(out, "MACHINE %s: DOWN: %s\n", r.Machine.Name, api.Down(r.Err))
			continue
		}
		_, _ = fmt.Fprintf(out, "MACHINE %s\n", r.Machine.Name)
		if err := printUsageSummary(out, r.Body); err != nil {
			_, _ = fmt.Fprintf(out, "DOWN: %v\n", err)
		}
	}
	return failedAll(res)
}

// machinesCmd lists the machines of machines.yaml with their health.
func machinesCmd(listed func() *api.Machines, base func() string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{Use: "machines", Short: "List the machines in machines.yaml with their health", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m := listed()
			ms := m.Machines
			if len(ms) == 0 {
				ms = []api.Machine{{Name: "(default)", URL: base()}}
			}
			def, _ := m.DefaultMachine()
			rows := api.Health(cmd.Context(), ms, def.Name)
			if f := cmd.Flag("selector"); f != nil && f.Value.String() != "" {
				sel, err := labels.Parse(f.Value.String())
				if err != nil {
					return err
				}
				kept := make([]api.HealthRow, 0, len(rows))
				for _, r := range rows {
					if sel.Matches(labels.Set(r.Labels)) {
						kept = append(kept, r)
					}
				}
				rows = kept
			}
			if asJSON {
				b, _ := json.MarshalIndent(map[string]any{"machines": rows}, "", "  ")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			t := tw(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(t, "NAME\tURL\tDEFAULT\tHEALTH\tQUEUE\tVERSION\tLABELS")
			for _, r := range rows {
				def := ""
				if r.Default {
					def = "yes"
				}
				if r.Head {
					def = strings.TrimPrefix(def+", head", ", ") // add and build go to the head
				}
				_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.URL, def, r.Health, r.Queue, r.Version, labels.Set(r.Labels))
			}
			return t.Flush()
		}}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}
