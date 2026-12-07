package client

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/docfile"
)

var byRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

// whoAsks is the name written into the log of state changes: the login name when it is a plain one.
func whoAsks() string {
	if u := os.Getenv("USER"); byRE.MatchString(u) {
		return u
	}
	return ""
}

type stateView struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Server      any       `json:"server"`
	UpdatedAt   time.Time `json:"updated_at"`
	Default     bool      `json:"default"`
	Installed   bool      `json:"installed"`
	FromSeed    bool      `json:"from_seed"`
	SHA256      string    `json:"sha256"`
	Slots       int       `json:"slots"`
	Context     int       `json:"context"`
	Image       string    `json:"image"`
	RenderError string    `json:"render_error"`
	FailedCode  string    `json:"failed_code"`
	Diff        string    `json:"diff"`
}

func readDoc(path string) ([]byte, error) {
	raw, err := readJob(path)
	if err != nil {
		return nil, err
	}
	return docfile.ToJSON(raw)
}

// stateCmd is "nexus state ...": the model server's named states.
func stateCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{Use: "state", Short: "Named states: what the model server runs while the queue has no experiment",
		Long: "A state is a named, managed configuration of the model server for the time the queue runs no\n" +
			"experiment. States are rows in the daemon's database: you create them, there is no limit, and\n" +
			"none is built in. One may be the default: the machine returns to it when the queue's work ends.\n" +
			"A state has no end; it stays until a job takes the machine or another state is applied."}
	var by string
	root.PersistentFlags().StringVar(&by, "by", whoAsks(), "who asks, for the log of state changes")
	q := func(extra url.Values) string {
		if extra == nil {
			extra = url.Values{}
		}
		if by != "" {
			extra.Set("by", by)
		}
		if len(extra) == 0 {
			return ""
		}
		return "?" + extra.Encode()
	}

	var limit, offset int
	list := &cobra.Command{Use: "list", Short: "List the states", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var r struct {
				States    []stateView `json:"states"`
				Total     int         `json:"total"`
				Default   string      `json:"default"`
				Installed string      `json:"installed"`
				Wanted    string      `json:"wanted"`
				WhenIdle  string      `json:"when_idle"`
			}
			if err := c().JSON(cmd.Context(), http.MethodGet, fmt.Sprintf("/v1/states?limit=%d&offset=%d", limit, offset), nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if r.Total == 0 {
				_, _ = fmt.Fprintln(out, "no states. When the queue's work ends, the baseline unit is restored.")
				_, _ = fmt.Fprintln(out, "create one with: nexus state set NAME FILE")
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tMARKS\tSLOTS\tCONTEXT\tSHA256\tDESCRIPTION")
			for _, s := range r.States {
				var marks []string
				if s.Default {
					marks = append(marks, "default")
				}
				if s.Installed {
					marks = append(marks, "installed")
				}
				if s.FromSeed {
					marks = append(marks, "seed")
				}
				if s.FailedCode != "" {
					marks = append(marks, "failed:"+s.FailedCode)
				}
				sha := s.RenderError
				if len(s.SHA256) >= 12 {
					sha = s.SHA256[:12]
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n", s.Name, strings.Join(marks, ","), s.Slots, s.Context, sha, s.Description)
			}
			_ = w.Flush()
			if shown := offset + len(r.States); shown < r.Total {
				_, _ = fmt.Fprintf(out, "%d of %d shown; the next page: --offset %d\n", len(r.States), r.Total, shown)
			}
			if r.Default == "" {
				_, _ = fmt.Fprintln(out, "no default: when the queue's work ends, the baseline unit is restored")
			} else {
				_, _ = fmt.Fprintf(out, "when the queue's work ends: %s\n", r.Default)
			}
			if r.WhenIdle != "" {
				_, _ = fmt.Fprintf(out, "once, when the queue next empties: %s\n", unitName(r.WhenIdle))
			}
			return nil
		}}
	list.Flags().IntVar(&limit, "limit", 100, "page size")
	list.Flags().IntVar(&offset, "offset", 0, "states to skip")

	show := &cobra.Command{Use: "show NAME", Short: "Show a state: its edits, the diff against the baseline and the unit's sha256", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var s stateView
			if err := c().JSON(cmd.Context(), http.MethodGet, "/v1/states/"+url.PathEscape(args[0]), nil, &s); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "state        %s\n", s.Name)
			if s.Description != "" {
				_, _ = fmt.Fprintf(out, "description  %s\n", s.Description)
			}
			_, _ = fmt.Fprintf(out, "default      %t\ninstalled    %t\n", s.Default, s.Installed)
			if s.FromSeed {
				_, _ = fmt.Fprintln(out, "origin       a seed; unchanged since")
			} else {
				_, _ = fmt.Fprintln(out, "origin       made or changed through the API")
			}
			_, _ = fmt.Fprintf(out, "changed      %s\n", s.UpdatedAt.Local().Format("2006-01-02 15:04:05"))
			if s.RenderError != "" {
				_, _ = fmt.Fprintf(out, "unit         not rendered (%s)\n", s.RenderError)
				return nil
			}
			_, _ = fmt.Fprintf(out, "slots        %d\ncontext      %d\nimage        %s\nsha256       %s\n", s.Slots, s.Context, s.Image, s.SHA256)
			if s.FailedCode != "" {
				_, _ = fmt.Fprintf(out, "failed       %s (it is passed over until it is changed or applied again)\n", s.FailedCode)
			}
			if s.Diff == "" {
				_, _ = fmt.Fprintln(out, "\nno edits: this state is the baseline unit")
			} else {
				_, _ = fmt.Fprintf(out, "\n%s", s.Diff)
			}
			return nil
		}}

	set := &cobra.Command{Use: "set NAME FILE", Short: "Create or replace a state from a JSON or YAML file with description and server (- reads standard input)", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDoc(args[1])
			if err != nil {
				return err
			}
			var r struct {
				State       stateView `json:"state"`
				Created     bool      `json:"created"`
				RestartsNow bool      `json:"restarts_now"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPut, "/v1/states/"+url.PathEscape(args[0])+q(nil), doc, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			verb := "changed"
			if r.Created {
				verb = "created"
			}
			_, _ = fmt.Fprintf(out, "%s %s: %d slots, context %d, sha256 %s\n", verb, r.State.Name, r.State.Slots, r.State.Context, r.State.SHA256)
			if r.RestartsNow {
				_, _ = fmt.Fprintln(out, "this state is installed: the model server restarts with the changed unit now")
			}
			return nil
		}}

	remove := &cobra.Command{Use: "remove NAME", Short: "Remove a state (refused while it is the default, installed or about to be applied)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := c().JSON(cmd.Context(), http.MethodDelete, "/v1/states/"+url.PathEscape(args[0])+q(nil), nil, nil); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "removed %s\n", args[0])
			return nil
		}}

	var whenIdle, baseline bool
	apply := &cobra.Command{Use: "apply [NAME]", Short: "Switch the model server to a state now (--baseline: to the baseline unit)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (len(args) == 1) == baseline {
				return errors.New("name one state, or give --baseline")
			}
			v := url.Values{}
			if len(args) == 1 {
				v.Set("name", args[0])
			}
			if whenIdle {
				v.Set("when_idle", "true")
			}
			var r struct {
				State    string `json:"state"`
				Applying bool   `json:"applying"`
				WhenIdle bool   `json:"when_idle"`
				Restarts bool   `json:"restarts"`
				Default  bool   `json:"default"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/state/apply"+q(v), nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			what := unitName(r.State)
			if r.State == "" {
				what = unitName("-")
			}
			switch {
			case r.WhenIdle:
				_, _ = fmt.Fprintf(out, "the queue is working: %s is installed once, when the queue next empties\n", what)
			case r.Restarts:
				_, _ = fmt.Fprintf(out, "applying %s: the model server restarts now (see: nexus status)\n", what)
			default:
				_, _ = fmt.Fprintf(out, "%s is installed already: nothing restarts\n", what)
			}
			if !r.Default {
				_, _ = fmt.Fprintln(out, "it stays until the next job; after the queue's work the machine returns to the default")
			}
			return nil
		}}
	apply.Flags().BoolVar(&whenIdle, "when-idle", false, "if the queue is working, switch once when it next empties instead of being refused")
	apply.Flags().BoolVar(&baseline, "baseline", false, "switch to the baseline unit instead of a state")

	var none bool
	def := &cobra.Command{Use: "default [NAME]", Short: "Designate the state the machine returns to when the queue's work ends (--none: restore the baseline unit)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (len(args) == 1) == none {
				return errors.New("name one state, or give --none")
			}
			v := url.Values{}
			if len(args) == 1 {
				v.Set("name", args[0])
			}
			var r struct {
				Default     string `json:"default"`
				RestartsNow bool   `json:"restarts_now"`
				Applied     string `json:"applied"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/state/default"+q(v), nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if r.Default == "" {
				_, _ = fmt.Fprintln(out, "no default: when the queue's work ends, the baseline unit is restored")
			} else {
				_, _ = fmt.Fprintf(out, "when the queue's work ends, the machine returns to %s\n", r.Default)
			}
			switch {
			case r.RestartsNow:
				_, _ = fmt.Fprintln(out, "the queue is idle: the model server restarts for it now")
			case r.Applied != "" && r.Applied != r.Default:
				_, _ = fmt.Fprintf(out, "nothing restarts now: %s was applied by hand and stays until the next job (nexus state apply switches now)\n", unitName(r.Applied))
			default:
				_, _ = fmt.Fprintln(out, "nothing restarts now")
			}
			return nil
		}}
	def.Flags().BoolVar(&none, "none", false, "designate no default")

	var replace bool
	imp := &cobra.Command{Use: "import FILE", Short: "Bring the states of a seed file (JSON or YAML: states, default) into the database", Args: cobra.ExactArgs(1),
		Long: "Without --replace an import only adds: it creates states that do not exist and were not seeded\n" +
			"before, and never overwrites or brings back a state that was changed or removed through the API.",
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDoc(args[0])
			if err != nil {
				return err
			}
			v := url.Values{}
			if replace {
				v.Set("replace", "true")
			}
			var r struct {
				States []struct {
					Name, Outcome, Why string
				} `json:"states"`
				Default string `json:"default"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/state/import"+q(v), doc, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			why := map[string]string{"exists": "a state of that name was made through the API", "changed": "it was changed through the API since it was seeded",
				"removed": "it was removed through the API"}
			for _, s := range r.States {
				if s.Why != "" {
					_, _ = fmt.Fprintf(out, "%-10s %s (%s; --replace overrides)\n", s.Outcome, s.Name, why[s.Why])
				} else {
					_, _ = fmt.Fprintf(out, "%-10s %s\n", s.Outcome, s.Name)
				}
			}
			switch r.Default {
			case "set":
				_, _ = fmt.Fprintln(out, "the seed's default was designated")
			case "kept":
				_, _ = fmt.Fprintln(out, "the default was left as it is (a seed's default is taken once, and only while none is designated; --replace overrides)")
			}
			return nil
		}}
	imp.Flags().BoolVar(&replace, "replace", false, "let the seed win over states that were changed or removed through the API")

	var n int
	log := &cobra.Command{Use: "log", Short: "The log of state changes, newest first", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var r struct {
				Changes []struct {
					At                            time.Time
					Kind, From, To, By, Job, Code string
				} `json:"changes"`
			}
			if err := c().JSON(cmd.Context(), http.MethodGet, fmt.Sprintf("/v1/state/changes?limit=%d", n), nil, &r); err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "WHEN\tWHAT\tFROM\tTO\tBY\tNOTE")
			for _, ch := range r.Changes {
				note := ch.Code
				if ch.Job != "" {
					note = "job " + ch.Job
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", ch.At.Local().Format("2006-01-02 15:04:05"), ch.Kind, ch.From, ch.To, ch.By, note)
			}
			return w.Flush()
		}}
	log.Flags().IntVar(&n, "limit", 30, "how many lines")

	root.AddCommand(list, show, set, remove, apply, def, imp, log)
	return root
}

// unitName says what a state pointer means; "-" stands for the baseline unit.
func unitName(name string) string {
	if name == "-" {
		return "the baseline unit"
	}
	return name
}
