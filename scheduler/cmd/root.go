// Package cmd wires the command line: one binary, with the daemon, the MCP bridge and the
// client verbs as subcommands.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	var cfgPath, addrFlag string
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
	root.PersistentFlags().StringVar(&addrFlag, "addr", "", "the daemon's address, host:port (default: listen from the configuration)")

	addr := func() string {
		if addrFlag != "" {
			return addrFlag
		}
		return cfg.Listen
	}
	path := func() string {
		if cfgPath != "" {
			return cfgPath
		}
		return config.Path()
	}

	root.AddCommand(daemon.NewCmd(Version, func() (*config.Config, string, error) {
		if addrFlag != "" {
			cfg.Listen = addrFlag
		}
		return cfg, path(), config.InitDirs()
	}))
	root.AddCommand(mcpbridge.NewCmd(addr))
	root.AddCommand(client.Commands(addr)...)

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
				if cfg.Machine.Adapter == "ssh" {
					if st, err := os.Stat(cfg.Machine.SSHWrapper); err != nil || st.IsDir() {
						return errors.New("config: machine.ssh_wrapper does not name a file")
					}
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %d tools allowlisted; listening on %s\n", len(cfg.Tools), cfg.Listen)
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
