// Package cmd wires the command line: one binary, with the daemon, the MCP bridge and the
// client verbs as subcommands.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"nexus/cmd/client"
	"nexus/cmd/daemon"
	"nexus/cmd/mcpbridge"
	"nexus/internal/config"
)

// Version is set via -ldflags at build time.
var Version = "dev"

// NewRootCmd builds the command tree.
func NewRootCmd() *cobra.Command {
	var cfgPath, urlFlag, listenFlag string
	var cfg *config.Config

	root := &cobra.Command{
		Use:     "nexus",
		Short:   "Experiment queue for an inference test machine",
		Version: Version,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Name() == "init" || cmd.Name() == "path" {
				return nil
			}
			var err error
			cfg, err = config.Load(cfgPath)
			return err
		},
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		SilenceErrors:     true,
	}
	root.PersistentFlags().StringVar(&cfgPath, "config", "", "configuration file (default "+config.Path()+")")
	root.PersistentFlags().StringVar(&urlFlag, "url", "", "the daemon's base URL, for the client verbs and mcp (default: url from the configuration, or NEXUS_URL)")

	base := func() string {
		if urlFlag != "" {
			return strings.TrimRight(urlFlag, "/")
		}
		return cfg.URL
	}
	path := func() string {
		if cfgPath != "" {
			return cfgPath
		}
		return config.Path()
	}

	daemonCmd := daemon.NewCmd(Version, func() (*config.Config, string, error) {
		if listenFlag != "" {
			cfg.Listen = listenFlag
		}
		return cfg, path(), config.InitDirs()
	})
	daemonCmd.Flags().StringVar(&listenFlag, "listen", "", "listen address, host:port (default: listen from the configuration)")
	root.AddCommand(daemonCmd)
	root.AddCommand(mcpbridge.NewCmd(base))
	root.AddCommand(client.Commands(base)...)

	conf := &cobra.Command{Use: "config", Short: "Write or check the configuration file"}
	var force bool
	initCmd := &cobra.Command{Use: "init", Short: "Write a commented starter configuration file", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := path()
			if _, err := os.Stat(p); err == nil && !force {
				return fmt.Errorf("%s exists; use --force to overwrite it", p)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(p, config.Starter, 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s; fill in the keys marked REQUIRED, then run: nexus config check\n", p)
			return nil
		}}
	initCmd.Flags().BoolVar(&force, "force", false, "overwrite an existing file")
	conf.AddCommand(initCmd,
		&cobra.Command{Use: "path", Short: "Print the configuration file's path", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), path())
				return nil
			}},
		&cobra.Command{Use: "check", Short: "Check that the configuration has everything the daemon needs", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := cfg.Validate(path()); err != nil {
					return err
				}
				if cfg.Machine.Kind == "ssh" {
					if st, err := os.Stat(cfg.Machine.SSHWrapper); err != nil || st.IsDir() {
						return errors.New("config: machine.ssh_wrapper does not name a file")
					}
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %d tools allowlisted; machine %s; listening on %s\n", len(cfg.Tools), cfg.Machine.Kind, cfg.Listen)
				return nil
			}})
	root.AddCommand(conf)
	return root
}

// Execute runs the command line.
func Execute() {
	if err := NewRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "nexus: "+err.Error())
		os.Exit(1)
	}
}
