// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

var clientKeyIdentityRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func newKeyCmd() *cobra.Command {
	none := func(*cobra.Command, []string) error { return nil }
	keyCmd := &cobra.Command{
		Use:               "key",
		Short:             "Generate and inspect local nxk_ API keys",
		PersistentPreRunE: none,
	}

	var identity, outPath string
	var force, genJSON bool
	generateCmd := &cobra.Command{
		Use:               "generate --identity AGENT [--out FILE] [--force] [--json]",
		Short:             "Generate a local nxk_ key into .nexus/identities/<agent> (mode 0600) and print only its SHA-256 fingerprint",
		Args:              cobra.NoArgs,
		PersistentPreRunE: none,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runKeyGenerate(identity, outPath, force, genJSON, cmd.OutOrStdout())
		},
	}
	generateCmd.Flags().StringVar(&identity, "identity", "", "agent/principal identity name (required)")
	generateCmd.Flags().StringVar(&outPath, "out", "", "target key file path (default .nexus/identities/<identity>)")
	generateCmd.Flags().BoolVar(&force, "force", false, "overwrite existing key file if present")
	generateCmd.Flags().BoolVar(&genJSON, "json", false, "output JSON metadata (never includes the raw key)")

	var fpIdentity string
	var fpJSON bool
	fingerprintCmd := &cobra.Command{
		Use:               "fingerprint [FILE]",
		Short:             "Print the SHA-256 fingerprint of a local nxk_ key file",
		Args:              cobra.MaximumNArgs(1),
		PersistentPreRunE: none,
		RunE: func(cmd *cobra.Command, args []string) error {
			file := ""
			if len(args) == 1 {
				file = args[0]
			}
			return runKeyFingerprint(file, fpIdentity, fpJSON, cmd.OutOrStdout())
		},
	}
	fingerprintCmd.Flags().StringVar(&fpIdentity, "identity", "", "agent/principal identity name (.nexus/identities/<identity>)")
	fingerprintCmd.Flags().BoolVar(&fpJSON, "json", false, "output JSON metadata")

	keyCmd.AddCommand(generateCmd, fingerprintCmd)
	return keyCmd
}

func runKeyGenerate(identity, outPath string, force, asJSON bool, out io.Writer) error {
	id := strings.TrimSpace(identity)
	if !clientKeyIdentityRE.MatchString(id) {
		return fmt.Errorf("invalid identity %q (expected alphanumeric, '.', '_', '-' up to 64 chars)", identity)
	}
	target := strings.TrimSpace(outPath)
	if target == "" {
		target = filepath.Join(".nexus", "identities", id)
	}
	if !force {
		if _, err := os.Stat(target); err == nil {
			return fmt.Errorf("key file %q already exists (pass --force to overwrite)", target)
		}
	}

	rawToken, shaHex, err := auth.GenerateAPIKey()
	if err != nil {
		return err
	}
	if err := writeClientKeyFile(target, rawToken+"\n"); err != nil {
		return err
	}
	if asJSON {
		b, _ := json.Marshal(struct {
			Identity string `json:"identity"`
			SHA256   string `json:"sha256"`
			Path     string `json:"path"`
			Prefix   string `json:"prefix"`
		}{
			Identity: id,
			SHA256:   shaHex,
			Path:     target,
			Prefix:   auth.KeyPrefix,
		})
		_, _ = fmt.Fprintln(out, string(b))
		return nil
	}
	_, _ = fmt.Fprintf(out, "identity=%s sha256=%s path=%s\n", id, shaHex, target)
	return nil
}

func runKeyFingerprint(file, identity string, asJSON bool, out io.Writer) error {
	target := strings.TrimSpace(file)
	if target == "" {
		id := strings.TrimSpace(identity)
		if id == "" {
			return errors.New("FILE or --identity is required")
		}
		if !clientKeyIdentityRE.MatchString(id) {
			return fmt.Errorf("invalid identity %q", identity)
		}
		target = filepath.Join(".nexus", "identities", id)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("read key file %q: %w", target, err)
	}
	tok := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(tok, auth.KeyPrefix) || len(tok) <= len(auth.KeyPrefix) {
		return fmt.Errorf("key file %q does not contain a valid %s token", target, auth.KeyPrefix)
	}
	shaHex := auth.HashAPIKey(tok)
	if asJSON {
		b, _ := json.Marshal(struct {
			SHA256 string `json:"sha256"`
			Path   string `json:"path"`
			Prefix string `json:"prefix"`
		}{
			SHA256: shaHex,
			Path:   target,
			Prefix: auth.KeyPrefix,
		})
		_, _ = fmt.Fprintln(out, string(b))
		return nil
	}
	_, _ = fmt.Fprintln(out, shaHex)
	return nil
}

func writeClientKeyFile(path, content string) error {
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
