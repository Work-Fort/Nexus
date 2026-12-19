// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func adminCmd(base func() string) *cobra.Command {
	root := &cobra.Command{Use: "admin", Short: "Administrative operations"}
	keyRoot := &cobra.Command{Use: "key", Short: "Issue, list, and revoke per-agent nxk_ API keys"}

	var identity, ttl, outPath string
	var asJSON bool
	create := &cobra.Command{
		Use:   "create --identity AGENT --out FILE [--ttl DURATION]",
		Short: "Create a revocable hashed nxk_ key, write it to FILE (mode 0600), and print metadata only",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(identity) == "" {
				return errors.New("--identity is required")
			}
			if strings.TrimSpace(outPath) == "" {
				return errors.New("--out is required so secret keys are never printed to the terminal")
			}
			reqBody, err := json.Marshal(struct {
				Identity string `json:"identity"`
				TTL      string `json:"ttl,omitempty"`
			}{
				Identity: strings.TrimSpace(identity),
				TTL:      strings.TrimSpace(ttl),
			})
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/admin/keys", reqBody)
			if err != nil {
				return err
			}
			var issued struct {
				ID        string `json:"id"`
				Identity  string `json:"identity"`
				Token     string `json:"token"`
				Prefix    string `json:"prefix"`
				CreatedAt string `json:"created_at"`
				ExpiresAt string `json:"expires_at"`
			}
			if err := json.Unmarshal(b, &issued); err != nil {
				return err
			}
			if issued.Token == "" {
				return errors.New("server response omitted generated key")
			}
			if err := writeSecretKeyFile(outPath, issued.Token+"\n"); err != nil {
				return err
			}
			if asJSON {
				meta, _ := json.Marshal(struct {
					ID        string `json:"id"`
					Identity  string `json:"identity"`
					Prefix    string `json:"prefix"`
					CreatedAt string `json:"created_at"`
					ExpiresAt string `json:"expires_at"`
					Out       string `json:"out"`
				}{
					ID:        issued.ID,
					Identity:  issued.Identity,
					Prefix:    issued.Prefix,
					CreatedAt: issued.CreatedAt,
					ExpiresAt: issued.ExpiresAt,
					Out:       outPath,
				})
				printJSON(cmd.OutOrStdout(), meta)
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "created %s identity=%s expires=%s out=%s\n", issued.ID, issued.Identity, issued.ExpiresAt, outPath)
			return nil
		},
	}
	create.Flags().StringVar(&identity, "identity", "", "agent/principal identity name (required)")
	create.Flags().StringVar(&ttl, "ttl", "", "key lifetime duration (e.g. 720h; default 30d)")
	create.Flags().StringVar(&outPath, "out", "", "path to write the nxk_ key file with mode 0600 (required)")
	create.Flags().BoolVar(&asJSON, "json", false, "output metadata JSON (never includes the raw key)")

	var listJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List issued API keys (metadata only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/admin/keys", nil)
			if err != nil {
				return err
			}
			if listJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var resp struct {
				Keys []domain.APIKey `json:"keys"`
			}
			if err := json.Unmarshal(b, &resp); err != nil {
				return err
			}
			if len(resp.Keys) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no api keys issued")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tIDENTITY\tPREFIX\tCREATED\tEXPIRES\tREVOKED")
			for _, k := range resp.Keys {
				rev := "-"
				if k.RevokedAt != nil {
					rev = k.RevokedAt.Format("2006-01-02T15:04:05Z")
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Identity, k.Prefix, k.CreatedAt.Format("2006-01-02T15:04:05Z"), k.ExpiresAt.Format("2006-01-02T15:04:05Z"), rev)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&listJSON, "json", false, "output raw JSON")

	revoke := &cobra.Command{
		Use:   "revoke KEY_ID",
		Short: "Revoke an API key by ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodDelete, "/v1/admin/keys/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printJSON(cmd.OutOrStdout(), b)
			return nil
		},
	}

	var regIdentity, regSHA256, regTTL string
	var regJSON bool
	register := &cobra.Command{
		Use:   "register --identity AGENT --sha256 HEX [--ttl DURATION] [--json]",
		Short: "Register a client-generated API key SHA-256 fingerprint across the cluster",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(regIdentity) == "" {
				return errors.New("--identity is required")
			}
			if strings.TrimSpace(regSHA256) == "" {
				return errors.New("--sha256 (or --hash) is required")
			}
			reqBody, err := json.Marshal(struct {
				Identity string `json:"identity"`
				SHA256   string `json:"sha256"`
				TTL      string `json:"ttl,omitempty"`
			}{
				Identity: strings.TrimSpace(regIdentity),
				SHA256:   strings.TrimSpace(regSHA256),
				TTL:      strings.TrimSpace(regTTL),
			})
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/admin/keys/register", reqBody)
			if err != nil {
				return err
			}
			if regJSON {
				printJSON(cmd.OutOrStdout(), b)
				return nil
			}
			var reg domain.APIKey
			if err := json.Unmarshal(b, &reg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "registered %s identity=%s expires=%s\n", reg.ID, reg.Identity, reg.ExpiresAt.Format("2006-01-02T15:04:05Z"))
			return nil
		},
	}
	register.Flags().StringVar(&regIdentity, "identity", "", "agent/principal identity name (required)")
	register.Flags().StringVar(&regSHA256, "sha256", "", "SHA-256 hex fingerprint of the client-generated nxk_ key (required)")
	register.Flags().StringVar(&regSHA256, "hash", "", "alias for --sha256")
	register.Flags().StringVar(&regTTL, "ttl", "", "key lifetime duration (e.g. 720h; default 30d)")
	register.Flags().BoolVar(&regJSON, "json", false, "output metadata JSON")

	keyRoot.AddCommand(create, register, list, revoke)
	root.AddCommand(keyRoot, webhooksCmd(base), policyCmd(base))
	return root
}

func writeSecretKeyFile(path, content string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create key directory %s: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open key file %s: %w", path, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("write key file %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod key file %s: %w", path, err)
	}
	return f.Close()
}
