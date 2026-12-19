// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// policyCmd manages the database-backed runtime authorization policy.
func policyCmd(base func() string) *cobra.Command {
	root := &cobra.Command{Use: "policy", Short: "Manage the runtime authorization policy stored in the daemon's database"}

	var getRaw, getJSON bool
	get := &cobra.Command{
		Use:   "get [--raw | --json]",
		Short: "Show the active policy revision (--raw prints only the HuJSON document)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/policy", nil)
			if err != nil {
				return err
			}
			return printPolicyRevision(cmd.OutOrStdout(), b, getRaw, getJSON)
		},
	}
	get.Flags().BoolVar(&getRaw, "raw", false, "print only the raw HuJSON policy document")
	get.Flags().BoolVar(&getJSON, "json", false, "print the raw JSON response")

	var comment string
	var expected int64
	var dryRun, setJSON bool
	set := &cobra.Command{
		Use:   "set FILE|- [--comment TEXT] [--expected-revision N] [--dry-run]",
		Short: "Validate and store a HuJSON policy file as the next revision (also the one-time import of an existing policy file)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var raw []byte
			var err error
			if args[0] == "-" {
				raw, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4<<20))
			} else {
				raw, err = os.ReadFile(args[0])
			}
			if err != nil {
				return fmt.Errorf("read policy: %w", err)
			}
			body := map[string]any{"raw_policy": string(raw), "comment": comment, "dry_run": dryRun}
			if cmd.Flags().Changed("expected-revision") {
				body["expected_revision"] = expected
			}
			reqBody, err := json.Marshal(body)
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPut, "/v1/admin/policy", reqBody)
			if err != nil {
				return err
			}
			return printPolicyResult(cmd.OutOrStdout(), b, setJSON)
		},
	}
	set.Flags().StringVar(&comment, "comment", "", "comment recorded with the revision")
	set.Flags().Int64Var(&expected, "expected-revision", 0, "fail with a conflict unless this is the active revision (0 = none yet)")
	set.Flags().BoolVar(&dryRun, "dry-run", false, "validate only; store nothing")
	set.Flags().BoolVar(&setJSON, "json", false, "print the raw JSON response")

	var histJSON bool
	history := &cobra.Command{
		Use:   "history",
		Short: "List policy revisions, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/policy/revisions", nil)
			if err != nil {
				return err
			}
			if histJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var resp struct {
				Revisions []domain.PolicyRevision `json:"revisions"`
			}
			if err := json.Unmarshal(b, &resp); err != nil {
				return err
			}
			if len(resp.Revisions) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no policy revisions stored")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "REVISION\tCREATED\tUPDATED BY\tSHA256\tCOMMENT")
			for _, r := range resp.Revisions {
				_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", r.Revision, r.CreatedAt.UTC().Format(time.RFC3339), r.UpdatedBy, shortSHA(r.SHA256), r.Comment)
			}
			return tw.Flush()
		},
	}
	history.Flags().BoolVar(&histJSON, "json", false, "print the raw JSON response")

	var showRaw, showJSON bool
	show := &cobra.Command{
		Use:   "show REVISION [--raw | --json]",
		Short: "Show one policy revision",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || n <= 0 {
				return fmt.Errorf("revision must be a positive integer")
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/policy/revisions/"+strconv.FormatInt(n, 10), nil)
			if err != nil {
				return err
			}
			return printPolicyRevision(cmd.OutOrStdout(), b, showRaw, showJSON)
		},
	}
	show.Flags().BoolVar(&showRaw, "raw", false, "print only the raw HuJSON policy document")
	show.Flags().BoolVar(&showJSON, "json", false, "print the raw JSON response")

	var rbComment string
	var rbExpected int64
	var rbDryRun, rbJSON bool
	rollback := &cobra.Command{
		Use:   "rollback REVISION [--comment TEXT] [--expected-revision N] [--dry-run]",
		Short: "Store an earlier revision again as the next revision (history stays immutable)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || n <= 0 {
				return fmt.Errorf("revision must be a positive integer")
			}
			body := map[string]any{"revision": n, "comment": rbComment, "dry_run": rbDryRun}
			if cmd.Flags().Changed("expected-revision") {
				body["expected_revision"] = rbExpected
			}
			reqBody, err := json.Marshal(body)
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/admin/policy/rollback", reqBody)
			if err != nil {
				return err
			}
			return printPolicyResult(cmd.OutOrStdout(), b, rbJSON)
		},
	}
	rollback.Flags().StringVar(&rbComment, "comment", "", "comment recorded with the new revision (default: rollback to revision N)")
	rollback.Flags().Int64Var(&rbExpected, "expected-revision", 0, "fail with a conflict unless this is the active revision")
	rollback.Flags().BoolVar(&rbDryRun, "dry-run", false, "validate only; store nothing")
	rollback.Flags().BoolVar(&rbJSON, "json", false, "print the raw JSON response")

	root.AddCommand(get, set, history, show, rollback)
	return root
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func printPolicyRevision(w io.Writer, b []byte, raw, asJSON bool) error {
	if asJSON {
		printJSON(w, b)
		return nil
	}
	var rev domain.PolicyRevision
	if err := json.Unmarshal(b, &rev); err != nil {
		return err
	}
	if raw {
		_, _ = fmt.Fprint(w, rev.RawPolicy)
		if n := len(rev.RawPolicy); n > 0 && rev.RawPolicy[n-1] != '\n' {
			_, _ = fmt.Fprintln(w)
		}
		return nil
	}
	_, _ = fmt.Fprintf(w, "revision %d  sha256 %s\nupdated by %s at %s\n", rev.Revision, rev.SHA256, rev.UpdatedBy, rev.CreatedAt.UTC().Format(time.RFC3339))
	if rev.Comment != "" {
		_, _ = fmt.Fprintf(w, "comment: %s\n", rev.Comment)
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprint(w, rev.RawPolicy)
	if n := len(rev.RawPolicy); n > 0 && rev.RawPolicy[n-1] != '\n' {
		_, _ = fmt.Fprintln(w)
	}
	return nil
}

func printPolicyResult(w io.Writer, b []byte, asJSON bool) error {
	if asJSON {
		printJSON(w, b)
		return nil
	}
	var res struct {
		DryRun bool `json:"dry_run"`
		domain.PolicyRevision
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return err
	}
	if res.DryRun {
		_, _ = fmt.Fprintf(w, "ok: policy is valid (dry run; would be revision %d, sha256 %s)\n", res.Revision, shortSHA(res.SHA256))
		return nil
	}
	_, _ = fmt.Fprintf(w, "stored revision %d sha256 %s by %s\n", res.Revision, shortSHA(res.SHA256), res.UpdatedBy)
	return nil
}
