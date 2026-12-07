package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

type engineVerifyView struct {
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Problems []string  `json:"problems"`
}

type engineStateView struct {
	Name             string            `json:"name"`
	Description      string            `json:"description"`
	Server           map[string]any    `json:"server"`
	Hash             string            `json:"hash"`
	UpdatedAt        time.Time         `json:"updated_at"`
	Verify           *engineVerifyView `json:"verify"`
	EngineConfigured bool              `json:"engine_configured"`
	Image            string            `json:"image"`
	PendingJobs      int               `json:"pending_jobs"`
}

func (s engineStateView) mark() string {
	switch {
	case s.Verify == nil:
		return "not verified"
	case s.Verify.OK:
		return "verified"
	}
	return "problem"
}

func printVerify(out io.Writer, v *engineVerifyView) {
	if v == nil {
		return
	}
	_, _ = fmt.Fprintf(out, "verified     %s at %s\n", map[bool]string{true: "ok", false: "problems"}[v.OK], v.At.Local().Format("2006-01-02 15:04:05"))
	for _, p := range v.Problems {
		_, _ = fmt.Fprintf(out, "  problem: %s\n", p)
	}
}

// engineStateCmd is "nexus engine-state ...": named settings of an engine for jobs.
func engineStateCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{Use: "engine-state", Short: "Named engine states: the settings of an engine that a job can refer to",
		Long: "An engine state holds an engine's name, image tag, flags or env and models_dir under a name.\n" +
			"A job refers to it with \"server\": {\"engine_state\": \"NAME\"} and may override settings; the job\n" +
			"keeps the resolved settings. Engine states are for jobs: they are never run while the queue is idle."}

	var limit, offset int
	list := &cobra.Command{Use: "list", Short: "List the engine states with their last check", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var r struct {
				States []engineStateView `json:"states"`
				Total  int               `json:"total"`
			}
			if err := c().JSON(cmd.Context(), http.MethodGet, fmt.Sprintf("/v1/engine-states?limit=%d&offset=%d", limit, offset), nil, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if r.Total == 0 {
				_, _ = fmt.Fprintln(out, "no engine states. create one with: nexus engine-state set NAME FILE")
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tCHECK\tENGINE\tIMAGE\tQUEUED\tDESCRIPTION")
			for _, s := range r.States {
				engine, _ := s.Server["engine"].(string)
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", s.Name, s.mark(), engine, s.Image, s.PendingJobs, s.Description)
			}
			_ = w.Flush()
			if shown := offset + len(r.States); shown < r.Total {
				_, _ = fmt.Fprintf(out, "%d of %d shown; the next page: --offset %d\n", len(r.States), r.Total, shown)
			}
			return nil
		}}
	list.Flags().IntVar(&limit, "limit", 100, "page size")
	list.Flags().IntVar(&offset, "offset", 0, "states to skip")

	show := &cobra.Command{Use: "show NAME", Short: "Show an engine state: its settings, its version and the last check", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var s engineStateView
			if err := c().JSON(cmd.Context(), http.MethodGet, "/v1/engine-states/"+url.PathEscape(args[0]), nil, &s); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "engine state %s\n", s.Name)
			if s.Description != "" {
				_, _ = fmt.Fprintf(out, "description  %s\n", s.Description)
			}
			_, _ = fmt.Fprintf(out, "version      %.12s\nchanged      %s\n", s.Hash, s.UpdatedAt.Local().Format("2006-01-02 15:04:05"))
			if !s.EngineConfigured {
				_, _ = fmt.Fprintln(out, "engine       not configured on this daemon")
			} else {
				_, _ = fmt.Fprintf(out, "image        %s\n", s.Image)
			}
			_, _ = fmt.Fprintf(out, "queued jobs  %d\n", s.PendingJobs)
			printVerify(out, s.Verify)
			if s.Verify == nil {
				_, _ = fmt.Fprintln(out, "verified     not since it changed (nexus engine-state verify NAME)")
			}
			_, _ = fmt.Fprintf(out, "\n%s\n", jsonText(s.Server))
			return nil
		}}

	set := &cobra.Command{Use: "set NAME FILE", Short: "Create or replace an engine state from a JSON or YAML file with description and server (- reads standard input)", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDoc(args[1])
			if err != nil {
				return err
			}
			var r struct {
				State   engineStateView `json:"state"`
				Created bool            `json:"created"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPut, "/v1/engine-states/"+url.PathEscape(args[0]), doc, &r); err != nil {
				return err
			}
			verb := "changed"
			if r.Created {
				verb = "created"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s %s (version %.12s); it is being verified (nexus engine-state show %s)\n", verb, r.State.Name, r.State.Hash, r.State.Name)
			if r.State.PendingJobs > 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d queued job(s) were made from it; they keep the settings they were given\n", r.State.PendingJobs)
			}
			return nil
		}}

	verify := &cobra.Command{Use: "verify NAME", Short: "Check an engine state now: the engine's rules, the directories and the image on the machine", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var s engineStateView
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/engine-states/"+url.PathEscape(args[0])+"/verify", nil, &s); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			printVerify(out, s.Verify)
			if s.Verify != nil && !s.Verify.OK {
				return fmt.Errorf("%s has problems", s.Name)
			}
			return nil
		}}

	var overrides string
	resolve := &cobra.Command{Use: "resolve NAME", Short: "Show what a job gets from the state with overrides (--overrides FILE: a server block's image_tag, flags, env, models_dir, memory_gib)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var body []byte
			if overrides != "" {
				var err error
				if body, err = readDoc(overrides); err != nil {
					return err
				}
			}
			var r struct {
				Server map[string]any `json:"server"`
				Render struct {
					Image   string
					Command []string
				} `json:"render"`
				Problems []string `json:"problems"`
				Warnings []string `json:"warnings"`
			}
			if err := c().JSON(cmd.Context(), http.MethodPost, "/v1/engine-states/"+url.PathEscape(args[0])+"/resolve", body, &r); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, p := range r.Problems {
				_, _ = fmt.Fprintf(out, "problem: %s\n", p)
			}
			for _, w := range r.Warnings {
				_, _ = fmt.Fprintf(out, "warning: %s\n", w)
			}
			if len(r.Problems) > 0 {
				return fmt.Errorf("the job would be refused")
			}
			_, _ = fmt.Fprintf(out, "image %s\n%s\n\n%s\n", r.Render.Image, strings.Join(r.Render.Command, " "), jsonText(r.Server))
			return nil
		}}
	resolve.Flags().StringVar(&overrides, "overrides", "", "a JSON or YAML file of overrides (- reads standard input)")

	remove := &cobra.Command{Use: "remove NAME", Short: "Remove an engine state; jobs made from it keep their settings", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := c().JSON(cmd.Context(), http.MethodDelete, "/v1/engine-states/"+url.PathEscape(args[0]), nil, nil); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "removed %s\n", args[0])
			return nil
		}}

	root.AddCommand(list, show, set, verify, resolve, remove)
	return root
}

func jsonText(v any) string {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return ""
	}
	return string(b)
}
