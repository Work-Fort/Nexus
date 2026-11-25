// Package cmd wires the command line: one binary, with the daemon, the MCP bridge and the
// client verbs as subcommands.
package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"nexus/cmd/client"
	"nexus/cmd/daemon"
	"nexus/cmd/mcpbridge"
	apiclient "nexus/internal/client"
	"nexus/internal/config"
	"nexus/internal/infra/steprun"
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
	var withJob bool
	stopCmd := &cobra.Command{Use: "stop", Short: "Shut the running daemon down; a running step is left for the next daemon unless --with-job", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := apiclient.New(base()).JSON(cmd.Context(), http.MethodPost, fmt.Sprintf("/v1/daemon/stop?with_job=%t", withJob), nil, nil); err != nil {
				return err
			}
			if withJob {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "stopping: the running step is stopped and the baseline restored first")
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "stopping: a running step is left running; the next daemon takes it over")
			}
			return nil
		}}
	stopCmd.Flags().BoolVar(&withJob, "with-job", false, "also stop the running step and restore the baseline (the job is resumed by the next daemon)")
	daemonCmd.AddCommand(stopCmd)
	root.AddCommand(daemonCmd)
	root.AddCommand(&cobra.Command{Use: "version", Short: "Print this program's version", Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) { _, _ = fmt.Fprintln(cmd.OutOrStdout(), "nexus", Version) }})
	// step-exec is the supervisor the daemon starts each step under; it is not for people.
	var seStatus, seLog, seDir, seEnv string
	var seMax int
	stepExec := &cobra.Command{Use: "step-exec -- COMMAND...", Hidden: true, Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return steprun.Supervise(seStatus, seLog, seDir, seEnv, seMax, args)
		}}
	stepExec.Flags().StringVar(&seStatus, "status", "", "file the exit code is left in")
	stepExec.Flags().StringVar(&seLog, "log", "", "file the command's output goes to")
	stepExec.Flags().StringVar(&seDir, "dir", "", "working directory")
	stepExec.Flags().StringVar(&seEnv, "env-file", "", "JSON file holding the environment")
	stepExec.Flags().IntVar(&seMax, "max-seconds", 0, "end the command after this long (0: no limit)")
	root.AddCommand(stepExec)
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
				for _, w := range cfg.ResourceWarnings() {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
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
