// Package client holds the command-line verbs. Each is a thin call to the daemon's REST API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func readJob(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	return b, nil
}

// withKind sets the job's "kind" in a job document (the flag wins over the file's own).
func withKind(doc []byte, kind string) ([]byte, error) {
	if kind == "" {
		return doc, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil || m == nil {
		return nil, fmt.Errorf("the job file is not one JSON object")
	}
	k, _ := json.Marshal(kind)
	m["kind"] = k
	return json.Marshal(m)
}

// withAfter sets the job's "start_after" in a job document: the ids of jobs it waits for (the
// flag wins over the file's own list). No ids leaves the document as it is.
func withAfter(doc []byte, ids []string) ([]byte, error) {
	if len(ids) == 0 {
		return doc, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil || m == nil {
		return nil, fmt.Errorf("the job file is not one JSON object")
	}
	a, _ := json.Marshal(ids)
	m["start_after"] = a
	return json.Marshal(m)
}

func printJSON(w io.Writer, b []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", " ") == nil {
		b = buf.Bytes()
	}
	_, _ = fmt.Fprintln(w, string(b))
}

// placed chooses the machine for doc among the machines --place may use (every machine of
// machines.yaml, or those -l matches), says which and why, and returns its client.
func placed(cmd *cobra.Command, fleet func() ([]api.Machine, bool), doc []byte) (*api.Client, error) {
	ms, _ := fleet()
	p, err := api.Place(cmd.Context(), ms, doc)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), p.Message())
	return api.New(p.Machine.URL), nil
}

type jobView struct {
	ID       string   `json:"id"`
	Owner    string   `json:"owner"`
	Priority int      `json:"priority"`
	State    string   `json:"state"`
	Error    string   `json:"error"`
	Warnings []string `json:"warnings"`
}

// Commands returns the client verbs. base yields the daemon's base URL.
func Commands(base func() string, fleet func() ([]api.Machine, bool), listed func() *api.Machines) []*cobra.Command {
	c := func() *api.Client { return api.New(base()) }
	call := func(ctx context.Context, method, path string, body []byte) ([]byte, error) {
		return c().Do(ctx, method, path, body)
	}

	var dryRun, place bool
	var kind string
	var after []string
	add := &cobra.Command{Use: "add JOB.json", Short: "Check a job file and put it in the queue (- reads standard input)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readJob(args[0])
			if err != nil {
				return err
			}
			if doc, err = withKind(doc, kind); err != nil {
				return err
			}
			if doc, err = withAfter(doc, after); err != nil {
				return err
			}
			c := c
			if place {
				pc, err := placed(cmd, fleet, doc)
				if err != nil {
					return err
				}
				c = func() *api.Client { return pc }
			}
			if dryRun {
				var d struct {
					Index         int      `json:"index"`
					Pending       int      `json:"pending"`
					After         string   `json:"after"`
					Before        string   `json:"before"`
					RestartBefore bool     `json:"restart_before"`
					IDTaken       bool     `json:"id_taken"`
					Warnings      []string `json:"warnings"`
					ImageAbsent   bool     `json:"image_absent"`
					RenderError   string   `json:"render_error"`
					Render        *struct {
						Diff string `json:"diff"`
						engineRender
					} `json:"render"`
				}
				if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs?dry_run=true", doc, &d); err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				_, _ = fmt.Fprintf(out, "ok: would be number %d of %d pending", d.Index, d.Pending+1)
				if d.After != "" {
					_, _ = fmt.Fprintf(out, ", after %s", d.After)
				}
				if d.Before != "" {
					_, _ = fmt.Fprintf(out, ", before %s", d.Before)
				}
				_, _ = fmt.Fprintf(out, "; server restart before it: %t\n", d.RestartBefore)
				if d.ImageAbsent {
					_, _ = fmt.Fprintln(out, "image not built yet")
				}
				if d.IDTaken {
					_, _ = fmt.Fprintln(out, "warning: a job with this id exists; a real submit would be refused")
				}
				for _, w := range d.Warnings {
					_, _ = fmt.Fprintln(out, "warning: "+w)
				}
				if d.Render != nil && d.Render.Engine != "" {
					printEngineRender(out, d.Render.engineRender)
				} else if d.Render != nil {
					_, _ = fmt.Fprintf(out, "variant sha256 %s\n%s", d.Render.SHA256, d.Render.Diff)
				} else {
					_, _ = fmt.Fprintf(out, "not rendered: %s\n", d.RenderError)
				}
				return nil
			}
			var j jobView
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs", doc, &j); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "queued %s (priority %d)\n", j.ID, j.Priority)
			for _, w := range j.Warnings {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
			}
			return nil
		}}

	validate := &cobra.Command{Use: "validate JOB.json", Short: "Check a job file without queueing it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readJob(args[0])
			if err != nil {
				return err
			}
			if doc, err = withKind(doc, kind); err != nil {
				return err
			}
			if doc, err = withAfter(doc, after); err != nil {
				return err
			}
			var v struct {
				Warnings []string `json:"warnings"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/validate", doc, &v); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "ok")
			for _, w := range v.Warnings {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
			}
			return nil
		}}

	render := &cobra.Command{Use: "render JOB.json", Short: "Print the unit a job would install and its diff against the baseline; changes nothing", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readJob(args[0])
			if err != nil {
				return err
			}
			var r struct {
				Unit, Diff        string
				StoppedCompanions []string `json:"stopped_companions"`
				engineRender
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/render", doc, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if r.Engine != "" {
				printEngineRender(out, r.engineRender)
				return nil
			}
			_, _ = fmt.Fprint(out, r.Unit)
			_, _ = fmt.Fprintf(out, "\n--- diff against the baseline (variant sha256 %s)\n%s", r.SHA256, r.Diff)
			if len(r.StoppedCompanions) > 0 {
				_, _ = fmt.Fprintf(out, "--- stopped while this unit is installed: %s\n", strings.Join(r.StoppedCompanions, ", "))
			}
			return nil
		}}

	var state, owner string
	var labelSel []string
	var limit, offset int
	var clusterList bool
	var asJSON bool
	list := &cobra.Command{Use: "list", Short: "List jobs: the active one, the queue in run order, then finished jobs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			q := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset)}}
			if state != "" {
				q.Set("state", state)
			}
			if owner != "" {
				q.Set("owner", owner)
			}
			for _, l := range labelSel {
				q.Add("label", l)
			}
			if clusterList {
				q.Set("lane", domain.LaneCluster)
				b, err := call(cmd.Context(), http.MethodGet, "/v1/jobs?"+q.Encode(), nil)
				if err != nil {
					return err
				}
				if asJSON {
					printJSON(cmd.OutOrStdout(), b)
					return nil
				}
				// the cluster job that drains or holds the members comes first: nothing is placed meanwhile
				if qb, err := call(cmd.Context(), http.MethodGet, "/v1/queue", nil); err == nil {
					var q struct {
						Cluster *domain.ClusterState `json:"cluster"`
					}
					if json.Unmarshal(qb, &q) == nil && q.Cluster != nil && q.Cluster.Job != nil {
						_, _ = fmt.Fprintln(cmd.OutOrStdout(), ClusterJobLine(q.Cluster.Job.ID, q.Cluster.Job.State, q.Cluster.Job.Hold))
					}
				}
				return printClusterList(cmd.OutOrStdout(), b)
			}
			if ms, all := fleet(); all {
				return fleetList(cmd, ms, "/v1/jobs?"+q.Encode(), asJSON)
			}
			b, err := call(cmd.Context(), http.MethodGet, "/v1/jobs?"+q.Encode(), nil)
			if err != nil {
				return err
			}
			if asJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var page struct {
				Jobs []struct {
					jobView
					Server       string               `json:"server"`
					ServedModels []string             `json:"served_models"`
					EngineStop   string               `json:"engine_stop"`
					Lane         string               `json:"lane"` // "" is the main lane
					Kind         string               `json:"kind"` // the job's own usage kind, "" when it set none
					Steps        int                  `json:"steps"`
					StepsDone    int                  `json:"steps_done"`
					SubmittedAt  time.Time            `json:"submitted_at"`
					StartedAt    *time.Time           `json:"started_at"`
					FinishedAt   *time.Time           `json:"finished_at"`
					WaitingFor   string               `json:"waiting_for"`
					Lease        string               `json:"lease"`
					Worker       *workerBrief         `json:"worker"`
					PausePending *domain.PausePending `json:"pause_pending"`
				} `json:"jobs"`
				Total int `json:"total"`
			}
			if err := json.Unmarshal(b, &page); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "STATE\tPRI\tID\tOWNER\tSERVER\tLANE\tKIND\tSTEPS\tWHEN (UTC)\tERROR\tWAITING FOR")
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
				server := j.Server
				if len(j.ServedModels) > 0 {
					server += " (serves " + strings.Join(j.ServedModels, ", ") + ")"
				}
				problem := j.Error
				switch j.EngineStop {
				case "failed":
					problem = strings.TrimSpace(problem + " engine stop failed")
				case "forced":
					problem = strings.TrimSpace(problem + " engine forced to stop")
				}
				kind := j.Kind
				if kind == "" {
					kind = "-"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\t%s\n", j.State, j.Priority, j.ID, j.Owner, server, lane, kind,
					j.StepsDone, j.Steps, when.UTC().Format("2006-01-02 15:04:05"), problem, waitingColumn(j.WaitingFor, j.Lease, j.Worker))
			}
			_ = tw.Flush()
			for _, j := range page.Jobs {
				if note := PauseNote(j.PausePending, time.Now()); note != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", j.ID, note)
				}
			}
			if page.Total > len(page.Jobs) {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "(%d of %d jobs; use --limit and --offset)\n", len(page.Jobs), page.Total)
			}
			return nil
		}}
	list.Flags().StringVar(&state, "state", "", "only these states, comma-separated")
	list.Flags().StringVar(&owner, "owner", "", "only this owner's jobs")
	list.Flags().StringArrayVar(&labelSel, "label", nil, "only jobs with this label: k=v or k (repeatable; every one must match)")
	list.Flags().IntVar(&limit, "limit", 100, "page size")
	list.Flags().IntVar(&offset, "offset", 0, "jobs to skip")
	list.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	list.Flags().BoolVar(&clusterList, "cluster", false, "a cluster head's jobs to place: those waiting to be placed (and why) and the placed ones with their member and state there")

	status := &cobra.Command{Use: "status [ID]", Short: "The queue's state, or one job with its step results and spans", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if ms, all := fleet(); all {
				if len(args) == 1 {
					return errors.New("--machine all shows the queues; a job id belongs to one machine, so name it with --machine NAME, or select one with --selector")
				}
				return fleetStatus(cmd, ms)
			}
			path := "/v1/queue"
			if len(args) == 1 {
				path = "/v1/jobs/" + url.PathEscape(args[0])
			}
			b, err := call(cmd.Context(), http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			if len(args) == 0 {
				// the queue's JSON stays on stdout; the GPU clocks get one line of their own on stderr
				var q struct {
					GPU *domain.GPUQueue `json:"gpu_clocks"`
				}
				if json.Unmarshal(b, &q) == nil && q.GPU != nil {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), GPULine(q.GPU))
				}
				if l := PauseLine(b, time.Now()); l != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				for _, l := range BuildQueueLines(b) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
			} else {
				for _, l := range BuildJobLines(b) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				for _, l := range EngineLines(b) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				for _, l := range TierLines(b) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				if l := WorkerLine(b); l != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				if l := LeaseLine(b); l != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				if l := PauseLine(b, time.Now()); l != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
				for _, l := range GateLines(b) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), l)
				}
			}
			return nil
		}}

	cancel := &cobra.Command{Use: "cancel ID", Short: "Cancel a job (pending: removed; running or paused: the step is stopped, the baseline restored)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var j jobView
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/"+url.PathEscape(args[0])+"/cancel", nil, &j); err != nil {
				return err
			}
			if j.State == "cancelled" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cancelled %s\n", j.ID)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cancel requested for %s (%s): the runner stops the step, then restores the baseline\n", j.ID, j.State)
			}
			return nil
		}}

	var pauseNow, pauseYield bool
	pauseJob := &cobra.Command{Use: "pause-job ID", Short: "Pause the running job; it keeps its results until resume-job or cancel (--yield on a paused job releases its server)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			server := "hold"
			if pauseYield {
				server = "yield"
			}
			var r struct {
				Job, Step, Wait, Server, Message string
				LosesUnit                        bool `json:"loses_unit"`
				RestartsStep                     bool `json:"restarts_step"`
				Release, Already                 bool
			}
			path := fmt.Sprintf("/v1/jobs/%s/pause?now=%t&server=%s", url.PathEscape(args[0]), pauseNow, server)
			if err := c().JSON(cmd.Context(), http.MethodPost, path, nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case r.Already:
				_, _ = fmt.Fprintf(out, "%s is already paused and holds no server: nothing to release\n", r.Job)
			case r.Release:
				_, _ = fmt.Fprintf(out, "releasing the server of paused job %s: the engine or server is stopped and the baseline restored; the job stays paused (resume-job brings the server back)\n", r.Job)
			case r.RestartsStep:
				_, _ = fmt.Fprintf(out, "pausing %s now: step %s is stopped; its tool cannot resume, so the step starts from the beginning on resume\n", r.Job, r.Step)
			case r.LosesUnit:
				_, _ = fmt.Fprintf(out, "pausing %s now: step %s is stopped; the unit in flight is lost and is done again on resume\n", r.Job, r.Step)
			case r.Wait == "tasks":
				_, _ = fmt.Fprintf(out, "pausing %s: the tool of step %s is asked to finish the tasks that are running and to start no new ones; the job pauses when it exits (status shows \"pausing\": \"tasks\" and since when)\n", r.Job, r.Step)
			case r.Wait == "install":
				_, _ = fmt.Fprintf(out, "pausing %s during its install: it pauses before its first step, once its server is installed\n", r.Job)
			case r.Wait == "unit":
				_, _ = fmt.Fprintf(out, "pausing %s after the current unit of step %s\n", r.Job, r.Step)
			default:
				_, _ = fmt.Fprintf(out, "pausing %s in step %s: at the next unit boundary if the tool reports progress (it has reported none yet), otherwise when the step ends (use --now to stop it at once)\n", r.Job, r.Step)
			}
			_, _ = fmt.Fprintln(out, r.Message)
			return nil
		}}
	pauseJob.Flags().BoolVar(&pauseNow, "now", false, "stop at once; the unit in flight is lost")
	pauseJob.Flags().BoolVar(&pauseYield, "yield", false, "restore the baseline and let other jobs run while this one is paused (default: hold the server); on a job already paused with its server held, release the server")

	resumeJob := &cobra.Command{Use: "resume-job ID", Short: "Resume a paused job (or take back a pause that has not happened yet)", Args: cobra.ExactArgs(1),
		Long: `Resume a paused job, or take back a pause that has not happened yet.

A job paused with the server held (the default) is the runner's own: it runs next, as soon
as the runner is free, ahead of every pending job.

A job paused with --yield gave the server and its turn away: on resume it waits in the
order like a pending job (priority, then position, then submit time) and runs when it is
first. It keeps its results and continues where it stopped. "nexus order" lists it with
the mark "resumes".`,
		RunE: func(cmd *cobra.Command, args []string) error {
			var r struct {
				Job, Step    string
				Withdrawn    bool
				QueuePaused  bool `json:"queue_paused"`
				RestartsStep bool `json:"restarts_step"`
				InTurn       bool `json:"in_turn"`
				Ahead        int
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/"+url.PathEscape(args[0])+"/resume", nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case r.Withdrawn:
				_, _ = fmt.Fprintf(out, "%s was not paused yet: the pause is taken back and the job runs on\n", r.Job)
			case r.RestartsStep:
				_, _ = fmt.Fprintf(out, "resuming %s: step %s starts from the beginning\n", r.Job, r.Step)
			case r.Step != "":
				_, _ = fmt.Fprintf(out, "resuming %s: step %s runs again and continues from its finished units\n", r.Job, r.Step)
			default:
				_, _ = fmt.Fprintf(out, "resuming %s with its next step\n", r.Job)
			}
			if r.InTurn {
				_, _ = fmt.Fprintf(out, "it yielded the server, so it waits for its turn by priority: %d job(s) run before it (nexus order)\n", r.Ahead)
			}
			if r.QueuePaused && !r.Withdrawn {
				_, _ = fmt.Fprintln(out, "the queue is paused: the job resumes when the queue does (nexus resume)")
			}
			return nil
		}}

	reprioritize := &cobra.Command{Use: "reprioritize ID N", Short: "Change the priority of a pending job, or of one waiting to resume (-100 to 100; higher runs first)", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.Atoi(args[1])
			if err != nil {
				return fmt.Errorf("priority must be an integer")
			}
			body, _ := json.Marshal(map[string]int{"priority": n})
			var j jobView
			if err := c().JSON(cmd.Context(), http.MethodPut, "/v1/jobs/"+url.PathEscape(args[0])+"/priority", body, &j); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s now has priority %d\n", j.ID, j.Priority)
			return nil
		}}

	move := &cobra.Command{Use: "move ID top|bottom|before|after [REF]", Short: "Move a pending job, or one waiting to resume, within its priority level", Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := map[string]string{"to": args[1]}
			if len(args) == 3 {
				req["ref"] = args[2]
			}
			body, _ := json.Marshal(req)
			var j jobView
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/"+url.PathEscape(args[0])+"/move", body, &j); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "moved %s\n", j.ID)
			return nil
		}}

	requeue := &cobra.Command{Use: "requeue ID", Short: "Queue a failed or cancelled job again as a new attempt", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var j struct {
				jobView
				Attempt int `json:"attempt"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/jobs/"+url.PathEscape(args[0])+"/requeue", nil, &j); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "queued %s (attempt %d, priority %d)\n", j.ID, j.Attempt, j.Priority)
			return nil
		}}

	order := &cobra.Command{Use: "order", Short: "The pending jobs in the order they will run; R marks a server restart", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var page struct {
				Jobs []struct {
					jobView
					Index         int    `json:"index"`
					Server        string `json:"server"`
					RestartBefore bool   `json:"restart_before"`
					ImageAbsent   bool   `json:"image_absent"`
					Resumes       bool   `json:"resumes"`
				} `json:"jobs"`
			}
			if err := c().JSON(cmd.Context(), http.MethodGet, "/v1/queue/order", nil, &page); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "#\tRESTART\tPRI\tID\tOWNER\tSERVER")
			for _, j := range page.Jobs {
				mark := ""
				if j.RestartBefore {
					mark = "R"
				}
				server := j.Server
				if j.ImageAbsent {
					server += " (image not built yet)"
				}
				if j.Resumes {
					server += " (resumes)"
				}
				_, _ = fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\t%s\n", j.Index, mark, j.Priority, j.ID, j.Owner, server)
			}
			return tw.Flush()
		}}

	var since int64
	var seconds int
	var waitJob string
	wait := &cobra.Command{Use: "wait", Short: "Wait until the queue changes, or until --job reaches a terminal state; prints JSON", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if waitJob != "" {
				return runWaitJob(cmd.Context(), cmd.OutOrStdout(), call, waitJob, seconds)
			}
			b, err := call(cmd.Context(), http.MethodGet, fmt.Sprintf("/v1/changes?since=%d&wait=%d", since, seconds), nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			return nil
		}}
	wait.Flags().Int64Var(&since, "since", 0, "the counter value last seen (0 answers at once)")
	wait.Flags().IntVar(&seconds, "seconds", 25, "longest wait (0..60 for queue wait, or total timeout with --job)")
	wait.Flags().StringVar(&waitJob, "job", "", "wait until this job reaches a terminal state (done, failed, cancelled)")

	queueVerb := func(use, short, path, said string) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if _, err := call(cmd.Context(), http.MethodPost, path, nil); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), said)
				return nil
			}}
	}
	var rsv struct {
		owner, note         string
		minutes, grace      int
		holdBackground, off bool
	}
	reserve := &cobra.Command{Use: "reserve", Short: "Reserve the main lane for one owner for a while (no arguments: show the reservation; --cancel: end it)", Args: cobra.NoArgs,
		Long: `Reserve the main lane for an owner: while the reservation is in force the main-lane jobs of other owners stay pending, and the owner's jobs start in their usual order. A job that is running is not touched.
It ends at the first of: --minutes after it was made; the grace period (once the owner's first main-lane job has started, when the owner has had no main-lane job running, pending or paused for --grace minutes); --cancel. One reservation exists at a time. A paused or halted queue stays so.
With no arguments the reservation in force is shown.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			var ans struct {
				Reservation *domain.Reservation `json:"reservation"`
				Ended       *domain.Reservation `json:"ended"`
			}
			do := func(method string, body []byte) error {
				b, err := call(cmd.Context(), method, "/v1/queue/reservation", body)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(b, &ans); err != nil {
					return fmt.Errorf("reserve: the answer is not understood: %w", err)
				}
				return nil
			}
			switch {
			case rsv.off:
				if cmd.Flags().NFlag() > 1 {
					return fmt.Errorf("--cancel takes no other flag")
				}
				if err := do(http.MethodDelete, nil); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(out, "reservation for %s cancelled\n", ans.Ended.Owner)
			case cmd.Flags().NFlag() == 0:
				if err := do(http.MethodGet, nil); err != nil {
					return err
				}
				if ans.Reservation == nil {
					_, _ = fmt.Fprintln(out, "no reservation: the main lane is open to every owner")
					return nil
				}
				_, _ = fmt.Fprintln(out, describeReservation(ans.Reservation))
			default:
				req := map[string]any{"owner": rsv.owner, "minutes": rsv.minutes, "hold_background": rsv.holdBackground, "note": rsv.note}
				if cmd.Flags().Changed("grace") {
					req["grace_minutes"] = rsv.grace
				}
				body, _ := json.Marshal(req)
				if err := do(http.MethodPost, body); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(out, "reserved: "+describeReservation(ans.Reservation))
			}
			return nil
		}}
	reserve.Flags().StringVar(&rsv.owner, "owner", "", "the owner whose jobs may run (required)")
	reserve.Flags().IntVar(&rsv.minutes, "minutes", 0, "how long the reservation lasts at most, 1 to 1440 (required)")
	reserve.Flags().IntVar(&rsv.grace, "grace", domain.DefaultReserveGrace, "minutes the owner may have no main-lane job, after its first one has started, before the reservation ends (0 to 120)")
	reserve.Flags().BoolVar(&rsv.holdBackground, "hold-background", false, "background-lane jobs of other owners do not start either (running ones continue)")
	reserve.Flags().StringVar(&rsv.note, "note", "", "a short note shown with the reservation")
	reserve.Flags().BoolVar(&rsv.off, "cancel", false, "end the reservation now")
	// unhalt prints what the runner does first, as the daemon says it
	unhalt := &cobra.Command{Use: "unhalt", Short: "Clear the halt flag after a fatal error has been looked at", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := call(cmd.Context(), http.MethodPost, "/v1/queue/unhalt", nil)
			if err != nil {
				return err
			}
			var ans struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(body, &ans); err != nil {
				return fmt.Errorf("unhalt: the answer is not understood: %w", err)
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "halt flag cleared")
			if ans.Message != "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), ans.Message)
			}
			return nil
		}}
	var formatTools bool
	format := &cobra.Command{Use: "format", Short: "Print the job format: fields, allowlisted tools, server rules, guard defaults", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := call(cmd.Context(), http.MethodGet, "/v1/job-format", nil)
			if err != nil {
				return err
			}
			if !formatTools {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var f domain.JobFormat
			if err := json.Unmarshal(b, &f); err != nil {
				return err
			}
			printTools(cmd.OutOrStdout(), f)
			return nil
		}}
	format.Flags().BoolVar(&formatTools, "tools", false, "print only what each tool accepts, as text: subcommands, the values of restricted flags, forbidden and queue-set flags")

	add.Flags().BoolVar(&dryRun, "dry-run", false, "check and render only, and say where the job would land")
	add.Flags().BoolVar(&place, "place", false, "choose the machine with the most room for the job's memory claim among the machines of machines.yaml (-l limits them by label), submit it there and say why")
	add.Flags().StringVar(&kind, "kind", "", "what the job's machine time counts as in the usage reports (sets \"kind\" in the job; one of the daemon's usage kinds, other or verify)")
	add.Flags().StringArrayVar(&after, "after", nil, "a job this one waits for (sets \"start_after\" in the job; repeat it for more): the job runs only after every one is done, and is cancelled with dependency_failed if one fails or is cancelled")
	validate.Flags().StringArrayVar(&after, "after", nil, "set the job's \"start_after\" (a job it waits for; repeatable) before checking it")
	validate.Flags().StringVar(&kind, "kind", "", "set the job's \"kind\" before checking it")
	notifyCmd := &cobra.Command{Use: "notify", Short: "Notifications"}
	notifyCmd.AddCommand(&cobra.Command{Use: "test", Short: "Post a test notification to the default topic and say what happened", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out struct {
				Delivered bool   `json:"delivered"`
				Cause     string `json:"cause"`
				Topic     string `json:"topic"`
				Waiting   int    `json:"waiting"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/notify/test", nil, &out); err != nil {
				return err
			}
			if !out.Delivered {
				return fmt.Errorf("not delivered to topic %s: %s (%d notifications waiting)", out.Topic, out.Cause, out.Waiting)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "delivered to topic %s (%d notifications waiting)\n", out.Topic, out.Waiting)
			return nil
		}})

	var dsk struct{ rescan, asJSON bool }
	diskCmd := &cobra.Command{Use: "disk", Short: "Show the watched volumes and the models on disk (--rescan: measure the model roots again first)", Args: cobra.NoArgs,
		Long: `Show what the daemon watches on the test machine's disks: each volume's size, used and free space against its minimum (status ok, low, unknown or not_mounted), and for each model root the size of each model and variant, and the unfinished downloads (*.incomplete files and .cache directories) with the ten largest.
The sizes of the model roots are as of the last scan (every disk.scan_minutes). --rescan starts a scan now and waits for it (a scan can take minutes); it is refused while one is already running. It only reads. With disk.tiering set it also shows the roots the daemon moves models between and its last moves (see the README, "Tiering"). --json prints the answer as the API gives it (sizes in bytes).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dsk.rescan {
				if _, err := call(cmd.Context(), http.MethodPost, "/v1/disk/scan", nil); err != nil {
					return err
				}
			}
			var st domain.DiskStatus
			var raw []byte
			for deadline := time.Now().Add(domain.DiskScanTimeout + time.Minute); ; {
				b, err := call(cmd.Context(), http.MethodGet, "/v1/disk", nil)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return fmt.Errorf("disk: the answer is not understood: %w", err)
				}
				raw = b
				if !dsk.rescan || !st.Scan.Scanning || time.Now().After(deadline) {
					break
				}
				select {
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				case <-time.After(time.Second):
				}
			}
			if dsk.asJSON {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(raw)))
				return nil
			}
			printDisk(cmd.OutOrStdout(), &st)
			return nil
		}}
	diskCmd.Flags().BoolVar(&dsk.rescan, "rescan", false, "measure the model roots again now and wait for the result")
	diskCmd.Flags().BoolVar(&dsk.asJSON, "json", false, "print the answer as JSON, sizes in bytes")

	var res struct{ asJSON bool }
	resourcesCmd := &cobra.Command{Use: "resources", Short: "Show the resources tools require (external hosts that sleep when idle), their state and the jobs that wait for them", Args: cobra.NoArgs,
		Long: `Show each resource of the daemon's resources block: its state (ready, not_ready, waking or unknown), the last readiness check, wake and keepalive (when, and how it ended: never any output), the counts since the daemon started, the tools that require it and the jobs that wait for it. A job that waits for a resource is checked and the resource woken once before its first step that needs it; a tool that exits with one of the resource's yield_exits is parked and put back in line by itself once the resource is back. --json prints the answer as the API gives it.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ms, all := fleet(); all {
				return fleetResources(cmd, ms, res.asJSON)
			}
			b, err := call(cmd.Context(), http.MethodGet, "/v1/resources", nil)
			if err != nil {
				return err
			}
			if res.asJSON {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
				return nil
			}
			var list []domain.ResourceStatus
			if err := json.Unmarshal(b, &list); err != nil {
				return fmt.Errorf("resources: the answer is not understood: %w", err)
			}
			printResources(cmd.OutOrStdout(), list)
			return nil
		}}
	resourcesCmd.Flags().BoolVar(&res.asJSON, "json", false, "print the answer as JSON")

	return append(append(outputCommands(base), buildCommands(base, fleet)...), []*cobra.Command{machinesCmd(listed, base), adminCmd(base), nodeCmd(c), storageCmd(c), bundleCmd(c), diskCmd, resourcesCmd, usageCmd(c, fleet), stateCmd(c), engineStateCmd(c), imageCmd(base), notifyCmd, add, validate, render, list, status, cancel, pauseJob, resumeJob, reprioritize, move, requeue, order, wait, format, reserve,
		queueVerb("pause", "Pause the queue: the runner finishes the current job, restores the baseline and waits", "/v1/queue/pause",
			"paused: the runner finishes the current job, restores the baseline and waits"),
		queueVerb("resume", "Resume a paused queue", "/v1/queue/resume", "resumed"),
		unhalt,
	}...)
}

// humanBytes writes a size in the largest binary unit that keeps it above 1.
func humanBytes(n int64) string {
	const k = 1024.0
	f := float64(n)
	for _, u := range []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"} {
		if f < k || u == "PiB" {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= k
	}
	return ""
}

// printDisk writes the disk status as text.
func printDisk(w io.Writer, st *domain.DiskStatus) {
	if !st.Enabled {
		_, _ = fmt.Fprintln(w, "the disk panel is off: the daemon watches no volume and no model root (disk.volumes, disk.model_roots)")
		return
	}
	if len(st.Volumes) > 0 {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "VOLUME\tPATH\tSIZE\tUSED\tFREE\tMIN FREE\tSTATUS")
		for _, v := range st.Volumes {
			if v.Status == domain.VolumeNotMounted {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t%s GiB\tnot mounted\n", v.Name, v.Path, domain.FmtGiB(v.MinFreeGiB))
				continue
			}
			if v.Status == domain.VolumeUnknown {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t%s GiB\t%s (%s)\n", v.Name, v.Path, domain.FmtGiB(v.MinFreeGiB), v.Status, v.Error)
				continue
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s GiB\t%s\n", v.Name, v.Path, humanBytes(v.SizeBytes), humanBytes(v.UsedBytes), humanBytes(v.FreeBytes), domain.FmtGiB(v.MinFreeGiB), v.Status)
		}
		_ = tw.Flush()
	}
	for _, r := range st.Roots {
		_, _ = fmt.Fprintf(w, "\nmodel root %s (%s)", r.Name, r.Path)
		if r.NotMounted {
			_, _ = fmt.Fprintf(w, ": not mounted (volume %s)\n", r.Volume)
			continue
		}
		if st.Scan.At == nil {
			_, _ = fmt.Fprintln(w, ": not scanned yet")
			continue
		}
		if r.Error != "" {
			_, _ = fmt.Fprintf(w, ": %s\n", r.Error)
			continue
		}
		_, _ = fmt.Fprintf(w, ": %s in %d models\n", humanBytes(r.TotalBytes), len(r.Models))
		for _, m := range r.Models {
			_, _ = fmt.Fprintf(w, "  %10s  %s\n", humanBytes(m.Bytes), m.Name)
			for _, v := range m.Variants {
				_, _ = fmt.Fprintf(w, "  %10s    %s/%s\n", humanBytes(v.Bytes), m.Name, v.Name)
			}
		}
		p := r.Partials
		_, _ = fmt.Fprintf(w, "  partials: %d files, %s (.cache directories: %s)\n", p.Count, humanBytes(p.Bytes), humanBytes(p.CacheBytes))
		for _, f := range p.Largest {
			_, _ = fmt.Fprintf(w, "  %10s    %s (%s)\n", humanBytes(f.Bytes), f.Path, f.Mtime.Local().Format("2006-01-02 15:04"))
		}
	}
	if t := st.Tiering; t != nil {
		for _, warn := range t.Warnings {
			_, _ = fmt.Fprintf(w, "\ntiering warning: %s\n", warn)
		}
	}
	if t := st.Tiering; t != nil && t.Preview {
		_, _ = fmt.Fprintf(w, "\ntiering is off; preview of %s (fast) to %s (cold), in the order units would be retired:\n", t.FastRoot, coldName(t))
		printTierUnits(w, t)
	} else if t != nil {
		_, _ = fmt.Fprintf(w, "\ntiering: models move between %s (fast) and %s (cold); a unit with a file changed in the last %d min stays%s\n", t.FastRoot, coldName(t), t.SettleMin, map[bool]string{true: "; cold storage is mounted by a command when it is not", false: ""}[t.Mounts])
		_, _ = fmt.Fprintf(w, "units on %s in retire order (retired only when a step's disk check on the fast volume would fail):\n", t.FastRoot)
		printTierUnits(w, t)
		for _, in := range t.Intakes {
			_, _ = fmt.Fprintf(w, "  %s from %s into cold storage: %s, %s of %s%s\n", in.Unit, in.Peer, in.State, humanBytes(in.DoneBytes), humanBytes(in.TotalBytes), map[bool]string{true: " (" + in.Detail + ")", false: ""}[in.Detail != ""])
		}
		for _, m := range t.Recent {
			_, _ = fmt.Fprintf(w, "  %s  %s\n", m.At.Local().Format("2006-01-02 15:04"), MoveLine(m))
		}
	}
	switch {
	case st.Scan.Scanning:
		_, _ = fmt.Fprintln(w, "\nscan: running")
	case st.Scan.At != nil:
		_, _ = fmt.Fprintf(w, "\nscan: %s, took %.0f s", st.Scan.At.Local().Format("2006-01-02 15:04"), st.Scan.Seconds)
		if st.Scan.Error != "" {
			_, _ = fmt.Fprintf(w, "; failed: %s", st.Scan.Error)
		}
		_, _ = fmt.Fprintln(w)
	case len(st.Roots) > 0:
		_, _ = fmt.Fprintln(w, "\nscan: none yet")
	}
}

// coldName names cold storage: its root here, or the peer's cold storage it is.
func coldName(t *domain.TierStatus) string {
	if t.ColdPeer != "" {
		return t.ColdPeer + "'s cold storage"
	}
	return t.ColdRoot
}

// printTierUnits lists the units of the tiering status: size, last use and its source, and the
// retire order or why the unit is kept.
func printTierUnits(w io.Writer, t *domain.TierStatus) {
	if t.PreviewError != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", t.PreviewError)
	}
	for _, u := range t.Units {
		state := "kept: " + u.Pin
		if u.RetireOrder > 0 {
			state = fmt.Sprintf("retire #%d", u.RetireOrder)
		}
		_, _ = fmt.Fprintf(w, "  %10s  %-40s  last use %s (%s)  %s\n", humanBytes(u.Bytes), u.Rel, u.LastUse.Local().Format("2006-01-02 15:04"), u.LastFrom, state)
	}
}

// describeReservation says in one line who the main lane is reserved for and until when.
func describeReservation(r *domain.Reservation) string {
	s := fmt.Sprintf("main lane reserved for %s until %s (grace %d min", r.Owner, r.EndsAt.Local().Format("15:04"), r.GraceMinutes)
	if r.FirstJobStarted {
		s += "; its first job has started"
		if r.GraceEndsAt != nil {
			s += ", no job now, grace ends " + r.GraceEndsAt.Local().Format("15:04:05")
		}
	}
	s += ")"
	if r.HoldBackground {
		s += ", holds the background lane"
	}
	if r.Note != "" {
		s += ": " + r.Note
	}
	return s
}

// printTools prints, for each tool, what a job may and may not pass.
// EngineLines says in words what a job on an engine ran on: the engine and its image, the
// directory and the read-only mounts, the settings, and the model ids the engine served. It
// returns nothing for a job on another server.
func EngineLines(job []byte) []string {
	var j struct {
		Spec struct {
			Server struct {
				Engine    string `json:"engine"`
				ModelsDir string `json:"models_dir"`
			} `json:"server"`
		} `json:"spec"`
		Run struct {
			Engine      string `json:"engine"`
			EngineImage string `json:"engine_image"`
			ServerFlags string `json:"server_flags"`
			Mounts      []struct {
				Source string `json:"source"`
				Target string `json:"target"`
			} `json:"engine_mounts"`
			Served []string `json:"served_models"`
			Note   string   `json:"served_models_note"`
			Config *struct {
				Path string `json:"path"`
				Text string `json:"text"`
			} `json:"engine_config"`
		} `json:"run"`
	}
	if json.Unmarshal(job, &j) != nil || j.Spec.Server.Engine == "" {
		return nil
	}
	out := []string{"engine " + j.Spec.Server.Engine + ", image " + j.Run.EngineImage}
	if j.Spec.Server.ModelsDir != "" {
		out = append(out, "models_dir "+j.Spec.Server.ModelsDir)
	}
	var mounts []string
	for _, m := range j.Run.Mounts {
		src := m.Source
		if src == "" {
			src = "(the models root)"
		}
		mounts = append(mounts, src+" -> "+m.Target)
	}
	if len(mounts) > 0 {
		out = append(out, "mounts (all read-only): "+strings.Join(mounts, "; "))
	}
	if j.Run.ServerFlags != "" {
		out = append(out, "settings: "+j.Run.ServerFlags)
	}
	if c := j.Run.Config; c != nil {
		out = append(out, "config file "+c.Path+" (read-only):")
		for _, l := range strings.Split(strings.TrimRight(c.Text, "\n"), "\n") {
			out = append(out, "  "+l)
		}
	}
	switch {
	case len(j.Run.Served) > 0:
		out = append(out, "serving: "+strings.Join(j.Run.Served, ", "))
	case j.Run.Note != "":
		out = append(out, "warning: "+j.Run.Note)
	}
	return out
}

func printTools(w io.Writer, f domain.JobFormat) {
	names := make([]string, 0, len(f.Tools))
	for name := range f.Tools {
		names = append(names, name)
	}
	sort.Strings(names)
	line := func(label string, values []string) {
		if len(values) > 0 {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", label, strings.Join(values, " "))
		}
	}
	if f.LocalImageName != "" && len(f.LocalImageTags) > 0 {
		_, _ = fmt.Fprintf(w, "locally built images: %s:TAG, where TAG matches %s (never pulled)\n", f.LocalImageName, strings.Join(f.LocalImageTags, " or "))
	}
	for _, e := range f.Engines {
		_, _ = fmt.Fprintf(w, "engine %s: image %s:TAG on the machine (never pulled); the baseline server is stopped while the job runs; takes %s", e.Name, e.ImageName, e.Params)
		if e.ModelsMount == domain.MountJobDir {
			_, _ = fmt.Fprint(w, " and models_dir (that one directory of the models root is mounted read-only)")
		}
		_, _ = fmt.Fprintln(w)
		var envs []string
		for name, rule := range e.AllowedEnv {
			envs = append(envs, name+" ("+rule+")")
		}
		sort.Strings(envs)
		line("allowed env", envs)
		line("env paths (in models_dir)", e.EnvPathVars)
		line("forbidden env", e.ForbiddenEnv)
		if cf := e.ConfigFile; cf != nil {
			_, _ = fmt.Fprintf(w, "  %-22s %s (%s), written from the job's config merged over the operator's defaults, mounted read-only\n", "config file", cf.ContainerPath, cf.Format)
			var rules []string
			for pat, rule := range cf.AllowedConfig {
				rules = append(rules, pat+" ("+rule+")")
			}
			sort.Strings(rules)
			line("allowed config (* is one name)", rules)
			line("config paths (a path in models root)", cf.ConfigPathKeys)
		}
		var mounts []string
		for _, m := range e.ExtraMounts {
			mounts = append(mounts, m.Source+" -> "+m.Target)
		}
		line("extra mounts (read-only)", mounts)
		line("allowed flags", e.AllowedFlags)
		line("model flags (a path in the models root)", e.ModelFlags)
		var ranges []string
		for flag, r := range e.FlagRanges {
			ranges = append(ranges, fmt.Sprintf("%s %d-%d", flag, r[0], r[1]))
		}
		sort.Strings(ranges)
		line("integer ranges", ranges)
	}
	for _, st := range f.EngineStates {
		_, _ = fmt.Fprintf(w, "engine state %s: engine %s, image tag %s; a job writes \"server\": {\"engine_state\": \"%s\"} and may override settings\n", st.Name, st.Engine, st.ImageTag, st.Name)
	}
	for _, name := range names {
		t := f.Tools[name]
		_, _ = fmt.Fprintln(w, name)
		line("first argument", t.Subcommands)
		flags := make([]string, 0, len(t.Restrict))
		for flag := range t.Restrict {
			flags = append(flags, flag)
		}
		sort.Strings(flags)
		for _, flag := range flags {
			need := "must be given, one of"
			if t.RestrictOptional {
				need = "if given, one of"
			}
			_, _ = fmt.Fprintf(w, "  %-22s %s: %s\n", flag, need, strings.Join(t.Restrict[flag], " "))
		}
		injected := make([]string, 0, len(t.Inject))
		for flag := range t.Inject {
			injected = append(injected, flag)
		}
		sort.Strings(injected)
		line("set by the queue", injected)
		line("forbidden", t.Forbid)
		if len(t.Flags) > 0 {
			line("the tool's flags", t.Flags)
			_, _ = fmt.Fprintln(w, "  a flag may be abbreviated as the tool allows; an unknown or ambiguous flag is refused")
		} else {
			line("allowed beside those", t.Allow)
			_, _ = fmt.Fprintln(w, "  any other flag is passed on, unless it could abbreviate a forbidden or queue-set flag")
		}
		_, _ = fmt.Fprintf(w, "  %-22s %v\n", "resumable", t.Resumable)
		if t.NoServer {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", "needs the model server", `no: a job of such tools may say "server": "stopped"`)
		}
		if t.BuildsImages {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", "builds images", "yes")
		}
	}
}

// GPULine is the one line "nexus status" prints for the GPU clocks.
func GPULine(g *domain.GPUQueue) string {
	if !g.Available {
		return "gpu clocks: unavailable (" + g.Reason + ")"
	}
	line := "gpu clocks: " + g.Level
	if line == "gpu clocks: " {
		line = "gpu clocks: level unknown"
	}
	names := g.Domains
	if len(names) == 0 {
		for d := range g.Clocks {
			names = append(names, d)
		}
		sort.Strings(names)
	}
	shown := false
	for _, d := range names {
		if mhz, ok := g.Clocks[d]; ok {
			line += fmt.Sprintf(" %s %d", d, mhz)
			shown = true
		}
	}
	if shown {
		line += " MHz"
	}
	if g.Pinned {
		line += "; pinned by nexus"
		if g.Requested != nil {
			line += " (" + g.Requested.Short() + ")"
		}
	}
	return line
}

// runText says how a command run ended: "ok", "exit 3" or "error", and when.
func runText(r *domain.ResourceRun) string {
	if r == nil {
		return "never"
	}
	what := r.Result
	if r.Exit != nil && r.Result == domain.RunExit {
		what = fmt.Sprintf("exit %d", *r.Exit)
	}
	return what + " at " + r.At.Local().Format("15:04:05")
}

// printResources writes the resources as text.
func printResources(w io.Writer, list []domain.ResourceStatus) {
	if len(list) == 0 {
		_, _ = fmt.Fprintln(w, "no resources are configured (the resources block of the configuration)")
		return
	}
	for _, r := range list {
		_, _ = fmt.Fprintf(w, "%s: %s\n", r.Name, strings.ReplaceAll(r.State, "_", " "))
		if r.HasWake {
			_, _ = fmt.Fprintf(w, "  last check: %s; last wake: %s (%d wakes, %d ready timeouts)\n", runText(r.LastCheck), runText(r.LastWake), r.Wakes, r.ReadyTimeouts)
		} else {
			_, _ = fmt.Fprintf(w, "  no wake command: it is only polled; last check: %s (%d ready timeouts)\n", runText(r.LastCheck), r.ReadyTimeouts)
		}
		if r.Keepalive {
			active := "idle: no job needs it"
			if r.KeepaliveActive {
				active = "running: a job needs it"
			}
			_, _ = fmt.Fprintf(w, "  keepalive: %s; last: %s (%d runs)\n", active, runText(r.LastKeepalive), r.Keepalives)
		}
		_, _ = fmt.Fprintf(w, "  waits up to %d min, checks every %d s; tools: %s\n", r.ReadyTimeoutMin, r.PollSeconds, strings.Join(r.Tools, ", "))
		for _, j := range r.Waiting {
			_, _ = fmt.Fprintf(w, "  waiting: %s (%s) since %s\n", j.Job, j.Why, j.Since.Local().Format("15:04:05"))
		}
	}
}

// engineRender is what the daemon says a job on an engine runs (service.RenderResult).
type engineRender struct {
	SHA256     string               `json:"sha256"`
	Engine     string               `json:"engine"`
	Image      string               `json:"image"`
	Command    []string             `json:"command"`
	RunCommand []string             `json:"run_command"`
	Mounts     []domain.EngineMount `json:"mounts"`
	ConfigFile *struct {
		Path, Format, SHA256, Text string
	} `json:"config_file"`
}

// printEngineRender prints everything a job on an engine runs, whatever the engine takes: the
// whole container run command (image, devices, ports, extra arguments, mounts, variables and the
// command after the image) one option to a line, the rendered config file where the engine reads
// one, and the mounts. The host's paths are <models root> and <job dir>; JOB-ID is the job's id.
func printEngineRender(out io.Writer, r engineRender) {
	_, _ = fmt.Fprintf(out, "engine %s, image %s (variant sha256 %s)\nthe baseline server is stopped while the job runs; the engine runs (<models root>, <job dir> and JOB-ID stand for the host's paths and the job's id):\n", r.Engine, r.Image, r.SHA256)
	words := r.RunCommand
	if len(words) == 0 {
		words = r.Command
	}
	var lines []string
	start := 0
	if len(words) > 2 && words[0] == "podman" {
		lines, start = []string{"podman run"}, 2
	}
	for i := start; i < len(words); i++ {
		line := shellWord(words[i])
		// an option with its value goes on one line
		if strings.HasPrefix(words[i], "-") && i+1 < len(words) && !strings.HasPrefix(words[i+1], "-") {
			i++
			line += " " + shellWord(words[i])
		}
		lines = append(lines, line)
	}
	for i, l := range lines {
		cont, indent := " \\", "    "
		if i == 0 {
			indent = "  "
		}
		if i == len(lines)-1 {
			cont = ""
		}
		_, _ = fmt.Fprintf(out, "%s%s%s\n", indent, l, cont)
	}
	if f := r.ConfigFile; f != nil {
		_, _ = fmt.Fprintf(out, "config file %s (%s, sha256 %s), mounted read-only:\n", f.Path, f.Format, f.SHA256)
		for _, l := range strings.Split(strings.TrimRight(f.Text, "\n"), "\n") {
			_, _ = fmt.Fprintf(out, "  %s\n", l)
		}
	}
	for _, m := range r.Mounts {
		src := m.Source
		if src == "" {
			src = "(the models root)"
		}
		_, _ = fmt.Fprintf(out, "mount (read-only): %s -> %s\n", src, m.Target)
	}
}

// shellWord quotes a word for display when it has a character a shell would not take as it is.
func shellWord(w string) string {
	if w != "" && strings.Trim(w, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+=:,./@%") == "" {
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}

// printClusterList writes a head's cluster queue: each job with its member and its state there,
// or why it waits to be placed.
func printClusterList(w io.Writer, b []byte) error {
	var page struct {
		Jobs []struct {
			jobView
			Cluster *struct {
				Lane        string `json:"lane"`
				Member      string `json:"member"`
				MemberJob   string `json:"member_job"`
				MemberState string `json:"member_state"`
				Waiting     string `json:"waiting"`
				Placements  int    `json:"placements"`
			} `json:"cluster"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal(b, &page); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "STATE\tPRI\tID\tOWNER\tLANE\tMEMBER\tMEMBER JOB\tON THE MEMBER\tERROR")
	for _, j := range page.Jobs {
		c := j.Cluster
		if c == nil {
			continue
		}
		state := j.State
		member, mj, there := c.Member, c.MemberJob, c.MemberState
		if member == "" {
			state, member, mj, there = "unplaced", "-", "-", c.Waiting
		}
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", state, j.Priority, j.ID, j.Owner, c.Lane, member, mj, there, j.Error)
	}
	return tw.Flush()
}

func isTerminalJobState(state string) bool {
	return state == "done" || state == "failed" || state == "cancelled"
}

func runWaitJob(ctx context.Context, out io.Writer, call func(context.Context, string, string, []byte) ([]byte, error), jobID string, totalSeconds int) error {
	if totalSeconds <= 0 {
		totalSeconds = 25
	}
	if totalSeconds > 86400 {
		totalSeconds = 86400
	}
	deadline := time.Now().Add(time.Duration(totalSeconds) * time.Second)
	for {
		jb, err := call(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(jobID), nil)
		if err != nil {
			return err
		}
		var jobDoc struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(jb, &jobDoc); err == nil && isTerminalJobState(jobDoc.State) {
			printJSON(out, jb)
			return nil
		}
		rem := int(time.Until(deadline).Seconds())
		if rem <= 0 {
			printJSON(out, jb)
			return nil
		}
		stepWait := rem
		if stepWait > 60 {
			stepWait = 60
		}
		qb, err := call(ctx, http.MethodGet, "/v1/queue", nil)
		if err != nil {
			return err
		}
		var q struct {
			Seq int64 `json:"seq"`
		}
		if err := json.Unmarshal(qb, &q); err != nil {
			return err
		}
		_, err = call(ctx, http.MethodGet, fmt.Sprintf("/v1/changes?since=%d&wait=%d", q.Seq, stepWait), nil)
		if err != nil {
			return err
		}
	}
}
