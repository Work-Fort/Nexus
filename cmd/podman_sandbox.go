// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/internal/infra/sandbox"
)

func newPodmanSandboxCmd() *cobra.Command {
	var allows []string
	none := func(*cobra.Command, []string) error { return nil }
	cmd := &cobra.Command{
		Use:               "_podman-sandbox [--allow SPEC]... -- podman run ...",
		Short:             "Internal helper: run a Podman build step inside a firewalled rootless netns",
		Hidden:            true,
		Args:              cobra.MinimumNArgs(2),
		PersistentPreRunE: none,
		SilenceUsage:      true,
		RunE: func(cmd *cobra.Command, args []string) error {
			rules, err := parseSandboxAllowFlags(allows)
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			code, err := sandbox.RunPodmanSandboxed(cmd.Context(), selfExe, rules, args, os.Stdin, os.Stdout, os.Stderr)
			if err != nil {
				if code != 0 {
					os.Exit(code)
				}
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&allows, "allow", nil, "Explicit cache endpoint (<ip-or-cidr>:<port>[/tcp|/udp])")
	return cmd
}

func newPodmanSandboxHoldCmd() *cobra.Command {
	var allows []string
	none := func(*cobra.Command, []string) error { return nil }
	cmd := &cobra.Command{
		Use:               "_podman-sandbox-netns-hold [--allow SPEC]...",
		Short:             "Internal helper: initialize nftables rules in child netns and wait for stdin EOF",
		Hidden:            true,
		Args:              cobra.NoArgs,
		PersistentPreRunE: none,
		SilenceUsage:      true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rules, err := parseSandboxAllowFlags(allows)
			if err != nil {
				return err
			}
			if len(allows) == 0 && len(rules) != 0 {
				return errors.New("unexpected sandbox rules")
			}
			return sandbox.HoldSandboxNetNS(cmd.Context(), rules, os.Stdout, os.Stdin)
		},
	}
	cmd.Flags().StringArrayVar(&allows, "allow", nil, "Explicit cache endpoint (<ip-or-cidr>:<port>[/tcp|/udp])")
	return cmd
}

func parseSandboxAllowFlags(entries []string) ([]sandbox.AllowRule, error) {
	rules := make([]sandbox.AllowRule, 0, len(entries))
	for _, raw := range entries {
		r, err := sandbox.ParseAllowEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("sandbox allow %q: %w", raw, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}
