// Package cmd wires the command line: one binary, with the daemon, the MCP bridge and the
// client verbs as subcommands.
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/scheduler/cmd/client"
	"github.com/Work-Fort/Nexus/scheduler/cmd/daemon"
	"github.com/Work-Fort/Nexus/scheduler/cmd/mcpbridge"
	apiclient "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/celexpr"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/ramdisk"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// Version is set via -ldflags at build time.
var Version = "dev"

// NewRootCmd builds the command tree.
func NewRootCmd() *cobra.Command {
	var cfgPath, urlFlag, listenFlag, machineFlag, selectorFlag string
	var cfg *config.Config
	var machines *apiclient.Machines
	var timeoutFlag time.Duration
	var target apiclient.Machine
	var fleet []apiclient.Machine

	root := &cobra.Command{
		Use:     "nexus",
		Short:   "Experiment queue for an inference test machine",
		Version: Version,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Name() == "init" || cmd.Name() == "path" {
				return nil
			}
			var err error
			cfg, err = config.Load(cfgPath)
			if err != nil {
				return err
			}
			if err := selectMachines(cmd, args, cfg, cfgPath, urlFlag, machineFlag, selectorFlag, &machines, &target, &fleet); err != nil {
				return err
			}
			wt := timeoutFlag
			if wt <= 0 && machines != nil {
				wt = machines.WriteTimeout
			}
			apiclient.SetWriteTimeout(wt)
			return nil
		},
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		SilenceErrors:     true,
	}
	root.PersistentFlags().StringVar(&cfgPath, "config", "", "configuration file (default "+config.Path()+")")
	root.PersistentFlags().StringVar(&urlFlag, "url", "", "the daemon's base URL, for the client verbs and mcp (default: see --machine)")

	root.PersistentFlags().DurationVar(&timeoutFlag, "timeout", 0, "how long a write waits for the daemon's answer (default 60s, or write_timeout in machines.yaml); reads keep their own limits")
	root.PersistentFlags().StringVar(&machineFlag, "machine", "", "the machine to talk to: a name from machines.yaml next to the configuration file, or \"all\" for list, status, usage and resources (default: the file's default, NEXUS_URL, or the configuration's url)")

	root.PersistentFlags().StringVarP(&selectorFlag, "selector", "l", "", "the machines to talk to, by their labels (Kubernetes label selector syntax: role=head, role!=head, role in (a,b), role notin (a,b), role, !role; comma for AND), instead of --machine; list, status, usage and resources take every machine that matches, the other verbs need exactly one")

	base := func() string {
		if target.URL != "" {
			return target.URL
		}
		return cfg.URL
	}
	fleetOf := func() ([]apiclient.Machine, bool) { return fleet, fleet != nil }
	path := func() string {
		if cfgPath != "" {
			return cfgPath
		}
		return config.Path()
	}

	daemonCmd := daemon.NewCmd(Version, func() (*config.Config, string, error) {
		useListenFlag(cfg, listenFlag)
		return cfg, path(), config.InitDirs()
	})
	daemonCmd.Flags().StringVar(&listenFlag, "listen", "", "listen address, host:port; replaces every address in listen (default: listen from the configuration)")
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
	var seStatus, seLog, seDir, seEnv, seMem string
	var seMax int
	stepExec := &cobra.Command{Use: "step-exec -- COMMAND...", Hidden: true, Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return steprun.Supervise(seStatus, seLog, seDir, seEnv, seMax, seMem, args)
		}}
	stepExec.Flags().StringVar(&seStatus, "status", "", "file the exit code is left in")
	stepExec.Flags().StringVar(&seLog, "log", "", "file the command's output goes to")
	stepExec.Flags().StringVar(&seDir, "dir", "", "working directory")
	stepExec.Flags().StringVar(&seEnv, "env-file", "", "JSON file holding the environment")
	stepExec.Flags().IntVar(&seMax, "max-seconds", 0, "end the command after this long (0: no limit)")
	stepExec.Flags().StringVar(&seMem, "memory-events", "", `a cgroup memory.events file ("cgroup": this process's own) to record a kill for memory from`)
	root.AddCommand(stepExec)
	root.AddCommand(mcpbridge.NewCmd(base, func() *apiclient.Machines { return machines }, func() string { return target.Name }))
	root.AddCommand(client.Commands(base, fleetOf, func() *apiclient.Machines { return machines })...)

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
	var checkJSON bool
	checkCmd := &cobra.Command{Use: "check", Short: "Check that the configuration has everything the daemon needs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cfg.Validate(path()); err != nil {
				return err
			}
			exprs, err := celexpr.New(cfg.ExprLimits())
			if err != nil {
				return err
			}
			if err := cfg.CheckExpressions(exprs); err != nil {
				return err
			}
			if cfg.Machine.Kind == "ssh" {
				if st, err := os.Stat(cfg.Machine.SSHWrapper); err != nil || st.IsDir() {
					return errors.New("config: machine.ssh_wrapper does not name a file")
				}
			}
			warnings := append(cfg.ResourceWarnings(), cfg.PeerWarnings()...)
			warnings = append(warnings, cfg.MemoryWarnings()...)
			warnings = append(warnings, buildWarnings(cfg)...)
			paths := cfg.ResolvedPaths()
			info := cfg.BothRolesInfo()
			if cfg.NoModelServer() {
				info = append(info, "no model server: baseline.manage is false and no engine is configured, so this machine takes builds, leases, holds and tiering moves; a job with steps needs a tool of its own")
			}
			if checkJSON {
				if warnings == nil {
					warnings = []string{}
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				if info == nil {
					info = []string{}
				}
				return enc.Encode(checkReport{OK: true, Warnings: warnings, Info: info, Paths: paths, Listen: cfg.PrimaryListen(), ListenAll: cfg.Listen})
			}
			for _, w := range warnings {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
			}
			for _, i := range info {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "info: "+i)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %d tools allowlisted; machine %s; listening on %s\n", len(cfg.Tools), cfg.Machine.Kind, strings.Join(cfg.Listen, ", "))
			for _, k := range checkPathOrder {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "path %s: %s\n", k, paths[k])
			}
			return nil
		}}
	checkCmd.Flags().BoolVar(&checkJSON, "json", false, "print the result as one JSON object (ok, warnings, info, paths, listen, listen_all)")
	conf.AddCommand(initCmd,
		&cobra.Command{Use: "path", Short: "Print the configuration file's path", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), path())
				return nil
			}},
		checkCmd)
	root.AddCommand(conf)
	return root
}

// useListenFlag applies daemon --listen: one address, in place of every address in listen.
func useListenFlag(cfg *config.Config, flag string) {
	if flag != "" {
		cfg.Listen = []string{flag}
	}
}

// checkReport is what "config check --json" prints.
// buildWarnings says when builds.workspace_root is not on a RAM disk: builds would fail
// with workspace_not_ram.
func buildWarnings(cfg *config.Config) []string {
	b := cfg.BuildSettings()
	if b == nil {
		return nil
	}
	ram, err := ramdisk.IsTmpfs(b.WorkspaceRoot)
	switch {
	case err != nil:
		return []string{"builds.workspace_root " + b.WorkspaceRoot + " could not be checked (" + err.Error() + "); builds need it on a RAM disk (tmpfs)"}
	case !ram:
		return []string{"builds.workspace_root " + b.WorkspaceRoot + " is not on a RAM disk (tmpfs): every build will fail with workspace_not_ram"}
	}
	return nil
}

type checkReport struct {
	OK        bool              `json:"ok"`
	Warnings  []string          `json:"warnings"`
	Info      []string          `json:"info"`
	Paths     map[string]string `json:"paths"`
	Listen    string            `json:"listen"`     // the primary address (the first)
	ListenAll []string          `json:"listen_all"` // every address, the primary first
}

// checkPathOrder is the order the human "config check" output lists the resolved paths in.
var checkPathOrder = []string{"db", "db_wal", "db_shm", "results_root", "baseline_backup", "states_seed_dir"}

// Execute runs the command line.
func Execute() {
	if err := NewRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "nexus: "+err.Error())
		os.Exit(1)
	}
}

// fleetVerbs are the verbs that take --machine all, by their path from the root.
var fleetVerbs = map[string]bool{"list": true, "status": true, "resources": true, "usage": true}

// selectMachines resolves --machine, --url, NEXUS_URL and machines.yaml into the one
// daemon the verb talks to, or the whole list for --machine all.
func selectMachines(cmd *cobra.Command, args []string, cfg *config.Config, cfgPath, urlFlag, machineFlag, selectorFlag string,
	machines **apiclient.Machines, target *apiclient.Machine, fleet *[]apiclient.Machine) error {
	cp := cfgPath
	if cp == "" {
		cp = config.Path()
	}
	m, err := apiclient.LoadMachines(apiclient.MachinesPath(cp))
	if err != nil {
		return err
	}
	*machines = m
	if f := cmd.Flags().Lookup("place"); f != nil && f.Changed {
		return placeCandidates(cmd, m, urlFlag, machineFlag, selectorFlag, fleet)
	}
	if selectorFlag != "" {
		return selectByLabels(cmd, args, m, urlFlag, machineFlag, selectorFlag, target, fleet)
	}
	sel := apiclient.Selection{URLFlag: urlFlag, MachineArg: machineFlag, EnvURL: os.Getenv("NEXUS_URL"), ConfigURL: cfg.URL,
		Submit: submitVerbs[cmd.Name()] && cmd.Parent() != nil && cmd.Parent().Parent() == nil}
	if machineFlag == apiclient.All {
		if p := cmd.Parent(); p == nil || p.Parent() != nil || !fleetVerbs[cmd.Name()] {
			return errors.New("--machine all is for list, status, usage and resources only; name one machine for this verb")
		}
		ms, err := m.Fleet(sel)
		if err != nil {
			return err
		}
		*fleet = ms
		return nil
	}
	*fleet = nil
	*target, err = m.Resolve(sel)
	return err
}

// submitVerbs queue a job: with machines.yaml marking a cluster head they go to it by default.
var submitVerbs = map[string]bool{"add": true, "build": true}

// placeCandidates: with --place the client chooses the machine itself, among every machine of
// machines.yaml or those --selector matches; --machine and --url name one and do not go with it.
func placeCandidates(cmd *cobra.Command, m *apiclient.Machines, urlFlag, machineFlag, text string, fleet *[]apiclient.Machine) error {
	if urlFlag != "" || machineFlag != "" {
		return errors.New("--place chooses the machine: limit the candidates with --selector (-l), not --machine or --url")
	}
	if len(m.Machines) == 0 {
		return errors.New("--place needs machines.yaml listing the machines to choose from (see nexus machines)")
	}
	if text == "" {
		*fleet = m.Machines
		return nil
	}
	ms, err := apiclient.SelectMachines(cmd.Context(), m.Machines, text)
	if err != nil {
		return err
	}
	*fleet = ms
	return nil
}

// selectByLabels resolves --selector into the machines it matches: for a verb that takes
// every machine (fleetVerbs) all of them, otherwise exactly one. nexus machines lists the
// machines that match instead (it reads the flag itself).
func selectByLabels(cmd *cobra.Command, args []string, m *apiclient.Machines, urlFlag, machineFlag, text string, target *apiclient.Machine, fleet *[]apiclient.Machine) error {
	switch {
	case urlFlag != "" || machineFlag != "":
		return errors.New("use --selector or --machine/--url, not both")
	case cmd.Name() == "mcp":
		return errors.New("--selector does not apply to the mcp bridge: its tools take a selector argument")
	case cmd.Name() == "machines":
		return nil
	}
	ms, err := apiclient.SelectMachines(cmd.Context(), m.Machines, text)
	if err != nil {
		return err
	}
	// status ID is one job on one machine, so it needs exactly one
	if p := cmd.Parent(); p != nil && p.Parent() == nil && fleetVerbs[cmd.Name()] && !(cmd.Name() == "status" && len(args) == 1) {
		*fleet = ms
		return nil
	}
	*fleet = nil
	*target, err = apiclient.OneMachine(ms, text)
	return err
}
