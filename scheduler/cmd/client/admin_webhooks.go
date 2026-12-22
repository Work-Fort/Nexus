// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// webhooksCmd manages the webhook subscriptions that get job events.
func webhooksCmd(base func() string) *cobra.Command {
	root := &cobra.Command{Use: "webhooks", Aliases: []string{"webhook"}, Short: "Manage the webhook subscriptions that get job events (Standard Webhooks)"}

	var hookURL, secretFile, secretOut, owner string
	var labels, events []string
	var addJSON bool
	add := &cobra.Command{
		Use:   "add --url URL [--secret-file FILE] [--owner SUBJECT] [--label k[=v]]... [--event TYPE]...",
		Short: "Subscribe a receiver to job events; without --secret-file a secret is generated and shown once",
		Long: "Subscribe a receiver to job events. Every --label must match for a job's events to be sent (none: every job); " +
			"--event limits the event types (none: all of " + strings.Join(domain.WebhookEventTypes(), ", ") + "). " +
			"The secret (whsec_...) signs every delivery; it is read from --secret-file, or generated and shown once " +
			"(written to --secret-out instead when given). It is never shown again. " +
			"--owner names a principal subject that may replay the subscription and read its deliveries without node:admin.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(hookURL) == "" {
				return errors.New("--url is required")
			}
			in := domain.WebhookInput{URL: strings.TrimSpace(hookURL), LabelFilter: labels, Events: events, Owner: strings.TrimSpace(owner)}
			if secretFile != "" {
				b, err := os.ReadFile(secretFile)
				if err != nil {
					return fmt.Errorf("read secret file: %w", err)
				}
				in.Secret = strings.TrimSpace(string(b))
			}
			body, err := json.Marshal(in)
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/admin/webhooks", body)
			if err != nil {
				return err
			}
			var created domain.CreatedWebhook
			if err := json.Unmarshal(b, &created); err != nil {
				return err
			}
			showSecret := secretFile == "" && secretOut == ""
			if secretFile == "" && secretOut != "" {
				if err := writeSecretKeyFile(secretOut, created.Secret+"\n"); err != nil {
					return err
				}
			}
			if addJSON {
				out := map[string]any{"id": created.ID, "url": created.URL, "label_filter": created.LabelFilter, "events": created.Events, "created_at": created.CreatedAt}
				if created.Owner != "" {
					out["owner"] = created.Owner
				}
				if showSecret {
					out["secret"] = created.Secret
				}
				meta, _ := json.Marshal(out)
				printJSON(cmd.OutOrStdout(), meta)
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "created %s url=%s\n", created.ID, created.URL)
			switch {
			case showSecret:
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secret: %s\n(shown once: keep it now)\n", created.Secret)
			case secretOut != "":
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secret written to %s\n", secretOut)
			}
			return nil
		},
	}
	add.Flags().StringVar(&hookURL, "url", "", "the receiver's http:// or https:// URL (required)")
	add.Flags().StringVar(&secretFile, "secret-file", "", "a file holding the secret (whsec_ and base64); default: a generated one")
	add.Flags().StringVar(&secretOut, "secret-out", "", "write a generated secret to this file (mode 0600) instead of showing it")
	add.Flags().StringArrayVar(&labels, "label", nil, "only jobs with this label: k=v or k (repeatable; every one must match)")
	add.Flags().StringArrayVar(&events, "event", nil, "only this event type (repeatable)")
	add.Flags().StringVar(&owner, "owner", "", "a principal subject that may replay this subscription and read its deliveries without node:admin")
	add.Flags().BoolVar(&addJSON, "json", false, "output JSON")

	var listJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List the webhook subscriptions (never their secrets)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/webhooks", nil)
			if err != nil {
				return err
			}
			if listJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var resp struct {
				Webhooks []domain.WebhookSubscription `json:"webhooks"`
			}
			if err := json.Unmarshal(b, &resp); err != nil {
				return err
			}
			if len(resp.Webhooks) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no webhook subscriptions")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tURL\tLABELS\tEVENTS\tOWNER\tCREATED\tSTATUS")
			for _, w := range resp.Webhooks {
				sels := make([]string, 0, len(w.LabelFilter))
				for _, s := range w.LabelFilter {
					sels = append(sels, s.String())
				}
				status := "enabled"
				if w.Disabled {
					status = "disabled"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", w.ID, w.URL, orAll(strings.Join(sels, ",")), orAll(strings.Join(w.Events, ",")), orDash(w.Owner),
					w.CreatedAt.Format("2006-01-02T15:04:05Z"), status)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&listJSON, "json", false, "output raw JSON")

	rm := &cobra.Command{
		Use:     "rm ID",
		Aliases: []string{"remove", "delete"},
		Short:   "Delete a webhook subscription with its kept events",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodDelete, "/v1/admin/webhooks/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			return nil
		},
	}

	var after string
	replay := &cobra.Command{
		Use:   "replay ID [--after WEBHOOK_ID]",
		Short: "Send again, in order, every kept event after an event id (default: every kept event)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p := "/v1/admin/webhooks/" + url.PathEscape(args[0]) + "/replay"
			if after != "" {
				p += "?after=" + url.QueryEscape(after)
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, p, nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			return nil
		},
	}
	replay.Flags().StringVar(&after, "after", "", "the last event id (webhook-id) the receiver has")

	var limit int
	deliveries := &cobra.Command{
		Use:   "deliveries ID",
		Short: "Show the newest delivery attempts of a subscription",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/webhooks/"+url.PathEscape(args[0])+"/deliveries?limit="+strconv.Itoa(limit), nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			return nil
		},
	}
	deliveries.Flags().IntVar(&limit, "limit", 50, "how many attempts (1 to 500)")

	root.AddCommand(add, list, rm, replay, deliveries)
	return root
}

func orAll(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
