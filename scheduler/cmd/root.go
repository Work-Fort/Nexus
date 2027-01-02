// Package cmd is the scheduler's part of the nexus command line: the client verbs, the MCP
// bridge, "config" and the hidden step supervisor, mounted into the nexus command tree, and
// what "nexus daemon" needs to run the scheduler beside the VM service.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	rootconfig "github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/cmd/client"
	"github.com/Work-Fort/Nexus/scheduler/cmd/daemon"
	"github.com/Work-Fort/Nexus/scheduler/cmd/mcpbridge"
	apiclient "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/celexpr"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudbackend"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/hivedir"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/ramdisk"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// GroupID is the help group of the scheduler's commands.
const GroupID = "scheduler"

// CLI holds the scheduler's flags and the configuration its commands share.
type CLI struct {
	version                                                       string
	cfgPath, urlFlag, machineFlag, selectorFlag, idFlag, credFlag string
	addrFlag                                                      string
	tlsFlags                                                      rootconfig.ClientTLSOptions
	timeoutFlag                                                   time.Duration
	cfg                                                           *config.Config
	// the daemon's command-line overrides, applied again to a reloaded config
	listenFlag, mtlsSANFlag string
	mtlsListenFlag          []string
	machines                *apiclient.Machines
	target                  apiclient.Machine
	fleet                   []apiclient.Machine
	// liveMetadataBlock reads the metadata addresses the live firewall table
	// drops (through the VM service's nexus-nft helper); nil when none is set.
	liveMetadataBlock func(ctx context.Context) ([]string, error)
}

// SetLiveMetadataBlock sets the reader config check uses on a cloud broker to
// report whether the live firewall table holds the metadata block.
func (c *CLI) SetLiveMetadataBlock(read func(ctx context.Context) ([]string, error)) {
	c.liveMetadataBlock = read
}

// Mount adds the scheduler's commands to root (the nexus command) and its --config flag,
// which names the one configuration file of both halves. Each command it adds has its own
// PersistentPreRunE (the scheduler's configuration and machines.yaml), so root's does not run
// for them.
func Mount(root *cobra.Command, version string) *CLI {
	c := &CLI{version: version}
	root.PersistentFlags().StringVar(&c.cfgPath, "config", "", "configuration file (default "+config.Path()+")")
	root.AddGroup(&cobra.Group{ID: GroupID, Title: "Scheduler commands:"})

	mount := func(cmds ...*cobra.Command) {
		for _, cmd := range cmds {
			cmd.GroupID = GroupID
			root.AddCommand(cmd)
		}
	}
	// these need no configuration: root's hook (the VM service's) must not run for them either
	none := func(*cobra.Command, []string) error { return nil }
	mount(&cobra.Command{Use: "version", Short: "Print this program's version", Args: cobra.NoArgs, PersistentPreRunE: none,
		Run: func(cmd *cobra.Command, _ []string) { _, _ = fmt.Fprintln(cmd.OutOrStdout(), "nexus", c.version) }})
	// step-exec is the supervisor the daemon starts each step under; it is not for people.
	var seStatus, seLog, seDir, seEnv, seArgv, seMem string
	var seMax int
	stepExec := &cobra.Command{Use: "step-exec [--argv-file FILE | -- COMMAND...]", Hidden: true, PersistentPreRunE: none,
		Args: func(_ *cobra.Command, args []string) error {
			if seArgv == "" && len(args) == 0 {
				return errors.New("step-exec: a command is needed (after -- or in --argv-file)")
			}
			return nil
		},
		RunE: func(_ *cobra.Command, args []string) error {
			return steprun.Supervise(seStatus, seLog, seDir, seEnv, seArgv, seMax, seMem, args)
		}}
	stepExec.Flags().StringVar(&seStatus, "status", "", "file the exit code is left in")
	stepExec.Flags().StringVar(&seLog, "log", "", "file the command's output goes to")
	stepExec.Flags().StringVar(&seDir, "dir", "", "working directory")
	stepExec.Flags().StringVar(&seEnv, "env-file", "", "JSON file holding the environment")
	stepExec.Flags().StringVar(&seArgv, "argv-file", "", "JSON file holding the command (read and removed)")
	stepExec.Flags().IntVar(&seMax, "max-seconds", 0, "end the command after this long (0: no limit)")
	stepExec.Flags().StringVar(&seMem, "memory-events", "", `a cgroup memory.events file ("cgroup": this process's own) to record a kill for memory from`)
	mount(stepExec)

	base := c.base
	fleetOf := func() ([]apiclient.Machine, bool) { return c.fleet, c.fleet != nil }
	listed := func() *apiclient.Machines { return c.machines }
	verbs := append([]*cobra.Command{mcpbridge.NewCmd(base, listed, func() string { return c.target.Name })}, client.Commands(base, fleetOf, listed)...)
	for _, v := range verbs {
		c.clientCmd(v)
	}
	mount(verbs...)

	conf := &cobra.Command{Use: "config", Short: "Write or check the configuration file (the scheduler: section)", PersistentPreRunE: c.preRun}
	var force bool
	initCmd := &cobra.Command{Use: "init", Short: "Write a commented starter configuration file", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := c.ConfigPath()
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
	checkCmd := &cobra.Command{Use: "check", Short: "Check that the scheduler: section has everything the daemon needs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := c.cfg
			var dbOverlaid []string
			if cfg.DB != "" {
				st, statErr := os.Stat(cfg.DB)
				if cfg.PostgresDB() || (statErr == nil && !st.IsDir()) {
					dbStore, err := infra.OpenReadOnly(cmd.Context(), cfg)
					if err != nil {
						return err
					}
					defer func() { _ = dbStore.Close() }()
					dbOverlaid, err = config.OverlayDB(cmd.Context(), dbStore, cfg)
					if err != nil {
						return fmt.Errorf("load db config: %w", err)
					}
				}
			}
			if err := cfg.Validate(c.ConfigPath()); err != nil {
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
			warnings = append(warnings, cfg.AuthWarnings()...)
			warnings = append(warnings, buildWarnings(cfg)...)
			paths := cfg.ResolvedPaths()
			info := cfg.BothRolesInfo()
			if len(dbOverlaid) > 0 {
				info = append(info, fmt.Sprintf("loaded DB-backed config sections from the database: %s", strings.Join(dbOverlaid, ", ")))
			}
			cloudLines := cfg.CloudCheckLines(cloudbackend.New(cfg, nil).Brokered)
			if cfg.IsCloudBroker() && !cfg.AllowsLocalWorkloads() {
				cloudLines = append(cloudLines, "metadata block: not required (scheduler.local_workloads is false: no local workloads run on this broker)")
			}
			if cfg.NeedsMetadataBlock() {
				mctx, mcancel := context.WithTimeout(cmd.Context(), 2*time.Second)
				results := append(cfg.CloudMetadataCheck(mctx), config.MetadataBlockLiveCheck(mctx, c.liveMetadataBlock))
				cloudLines = append(cloudLines, config.MetadataCheckLines(results)...)
				mcancel()
			}
			var cloudErrs []string
			for _, line := range cloudLines {
				if e, ok := strings.CutPrefix(line, "error: "); ok {
					cloudErrs = append(cloudErrs, e)
				} else if w, ok := strings.CutPrefix(line, "warning: "); ok {
					warnings = append(warnings, w)
				} else {
					info = append(info, line)
				}
			}
			if len(cloudErrs) > 0 {
				return fmt.Errorf("config: cloud check failed: %s", strings.Join(cloudErrs, "; "))
			}
			if cfg.NoModelServer() {
				info = append(info, "no model server: baseline.manage is false and no engine is configured, so this machine takes builds, leases, holds and tiering moves; a job with steps needs a tool of its own")
			}
			if !cfg.Enabled {
				info = append(info, "scheduler.enabled is false: nexus daemon does not run the scheduler")
			}
			if checkJSON {
				if warnings == nil {
					warnings = []string{}
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				if info == nil {
					info = []string{}
				}
				return enc.Encode(checkReport{OK: true, Enabled: cfg.Enabled, Warnings: warnings, Info: info, Paths: paths, Listen: cfg.PrimaryListen(), ListenAll: cfg.Listen})
			}
			for _, w := range warnings {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
			}
			for _, i := range info {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "info: "+i)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %d tools allowlisted; machine %s; listening on %s\n", len(cfg.Tools), cfg.Machine.Kind, strings.Join(cfg.Listen, ", "))
			for _, k := range checkPathOrder {
				if v, ok := paths[k]; ok { // PostgreSQL has no -wal and -shm files
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "path %s: %s\n", k, v)
				}
			}
			return nil
		}}
	checkCmd.Flags().BoolVar(&checkJSON, "json", false, "print the result as one JSON object (ok, enabled, warnings, info, paths, listen, listen_all)")
	conf.AddCommand(initCmd,
		&cobra.Command{Use: "path", Short: "Print the configuration file's path", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), c.ConfigPath())
				return nil
			}},
		checkCmd)
	for _, sc := range client.ConfigCommands(base) {
		c.clientCmd(sc)
		conf.AddCommand(sc)
	}
	mount(conf)
	return c
}

// clientCmd gives a command that talks to a daemon the scheduler's hook and the flags that
// pick the daemon.
func (c *CLI) clientCmd(cmd *cobra.Command) {
	cmd.PersistentPreRunE = c.preRun
	f := cmd.PersistentFlags()
	f.StringVar(&c.urlFlag, "url", "", "the daemon's base URL, for the client verbs and mcp (default: see --machine)")
	f.DurationVar(&c.timeoutFlag, "timeout", 0, "how long a write waits for the daemon's answer (default 60s, or write_timeout in machines.yaml); reads keep their own limits")
	f.StringVar(&c.machineFlag, "machine", "", "the machine to talk to: a name from machines.yaml next to the configuration file, or \"all\" for list, status, usage and resources (default: the file's default, NEXUS_SCHEDULER__URL, or the configuration's scheduler.url)")
	f.StringVarP(&c.selectorFlag, "selector", "l", "", "the machines to talk to, by their labels (Kubernetes label selector syntax: role=head, role!=head, role in (a,b), role notin (a,b), role, !role; comma for AND), instead of --machine; list, status, usage and resources take every machine that matches, the other verbs need exactly one")
	f.StringVar(&c.idFlag, "identity", "", "client identity name under .nexus/identities/<name> or $XDG_CONFIG_HOME/nexus/identities/<name>")
	f.StringVar(&c.credFlag, "credentials-file", "", "path to Bearer token/nxk_ key file")
	f.StringVar(&c.tlsFlags.CertFile, "client-cert", "", "mutual-TLS client certificate PEM (env "+rootconfig.EnvClientCert+")")
	f.StringVar(&c.tlsFlags.KeyFile, "client-key", "", "mutual-TLS client private key PEM (env "+rootconfig.EnvClientKey+")")
	f.StringVar(&c.tlsFlags.CAFile, "ca-cert", "", "CA certificate PEM that signed the daemon's certificate (env "+rootconfig.EnvCACert+")")
}

// daemonAnnotation marks the commands that control the local daemon (nexus daemon stop,
// restart and reload): they find the daemon the way the VM commands do.
const daemonAnnotation = "nexus/daemon-control"

// daemonCmd is clientCmd for a command that controls the daemon itself. Unless --url,
// --machine, --selector or (without --addr) NEXUS_SCHEDULER__URL names a daemon, it finds the daemon exactly
// like the VM commands: --addr, NEXUS_ADDR, the daemons list, then "listen" in the
// configuration file (default 127.0.0.1:8377). It signs in the same way too: the client
// certificate, key and CA (--client-cert/--client-key/--ca-cert or NEXUS_CLIENT_CERT,
// NEXUS_CLIENT_KEY, NEXUS_CA_CERT) and the token (--credentials-file, --identity, ...).
// scheduler.url is not used: it is where other machines reach this daemon, which may be a
// mutual-TLS listener, while the VM commands go to the local listen address.
func (c *CLI) daemonCmd(cmd *cobra.Command) {
	c.clientCmd(cmd)
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[daemonAnnotation] = "true"
	cmd.PersistentFlags().StringVar(&c.addrFlag, "addr", "", "the daemon's URL, as for the VM commands (default: NEXUS_ADDR, the daemons list, then listen in the configuration)")
}

// preRun loads the scheduler's configuration and machines.yaml and resolves the daemon a verb
// talks to.
func (c *CLI) preRun(cmd *cobra.Command, args []string) error {
	if cmd.Name() == "init" || cmd.Name() == "path" {
		return nil
	}
	tlsCfg, err := rootconfig.ResolveClientTLS(c.tlsFlags)
	if err != nil {
		return err
	}
	apiclient.SetTLSConfig(tlsCfg)
	rootconfig.SetClientTLS(tlsCfg)
	creds, err := rootconfig.ResolveClientCredentials(rootconfig.DiscoveryOptions{
		CredentialsFile: c.credFlag,
		Identity:        c.idFlag,
	})
	if err != nil {
		return err
	}
	apiclient.SetBearerToken(creds.Token)

	c.cfg, err = config.Load(c.cfgPath)
	if err != nil {
		return err
	}
	named := c.urlFlag != "" || c.machineFlag != "" || c.selectorFlag != "" || os.Getenv("NEXUS_SCHEDULER__URL") != ""
	urlFlag := c.urlFlag
	daemonCtl := cmd.Annotations[daemonAnnotation] != ""
	if daemonCtl && c.urlFlag == "" && c.machineFlag == "" && c.selectorFlag == "" && (c.addrFlag != "" || !named) {
		// a daemon control command: find the daemon like the VM commands do
		urlFlag = rootconfig.ResolveDaemonAddr(cmd.Context(), c.addrFlag, creds.DaemonURLs, c.ConfigPath(), "http://"+rootconfig.DefaultListenAddr)
	} else if !named && len(creds.DaemonURLs) > 0 {
		c.cfg.URL = rootconfig.SelectHealthyDaemon(cmd.Context(), creds.DaemonURLs, rootconfig.DefaultDaemonProbeTimeout)
	}
	if err := selectMachines(cmd, args, c.cfg, c.cfgPath, urlFlag, c.machineFlag, c.selectorFlag, &c.machines, &c.target, &c.fleet); err != nil {
		return err
	}
	wt := c.timeoutFlag
	if wt <= 0 && c.machines != nil {
		wt = c.machines.WriteTimeout
	}
	apiclient.SetWriteTimeout(wt)
	return nil
}

func (c *CLI) base() string {
	if c.target.URL != "" {
		return c.target.URL
	}
	return c.cfg.URL
}

// ConfigPath is the configuration file: --config, or the default.
func (c *CLI) ConfigPath() string {
	if c.cfgPath != "" {
		return c.cfgPath
	}
	return config.Path()
}

// ErrRestartRequested signals that "nexus daemon restart" requested an in-place re-exec.
var ErrRestartRequested = daemon.ErrRestartRequested

// ErrStateless is in every refusal of what a stateless broker cannot have.
var ErrStateless = config.ErrStateless

// DaemonStopCmd is "nexus daemon stop": it asks the running daemon to shut down.
func (c *CLI) DaemonStopCmd() *cobra.Command {
	var withJob bool
	stopCmd := &cobra.Command{Use: "stop", Short: "Shut the running daemon down; a running step is left for the next daemon unless --with-job", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := apiclient.New(c.base()).JSON(cmd.Context(), http.MethodPost, fmt.Sprintf("/v1/daemon/stop?with_job=%t", withJob), nil, nil); err != nil {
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
	c.daemonCmd(stopCmd)
	return stopCmd
}

// DaemonReloadCmd is "nexus daemon reload": it asks the running daemon to re-read its config file
// and apply engines, tools and peers.accept_workers_from without a restart.
func (c *CLI) DaemonReloadCmd() *cobra.Command {
	reloadCmd := &cobra.Command{Use: "reload", Short: "Re-read the config file and apply engines, tools and peers.accept_workers_from live; running jobs are not touched", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var res struct {
				Engines                int      `json:"engines"`
				Tools                  int      `json:"tools"`
				AcceptWorkersFrom      int      `json:"accept_workers_from"`
				RestartRequiredChanges []string `json:"restart_required_changes"`
			}
			if err := apiclient.New(c.base()).JSON(cmd.Context(), http.MethodPost, "/v1/admin/reload", nil, &res); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "config reloaded: %d engines, %d tools, %d accept_workers_from entries\n", res.Engines, res.Tools, res.AcceptWorkersFrom)
			for _, w := range res.RestartRequiredChanges {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "warning: "+w)
			}
			return nil
		}}
	c.daemonCmd(reloadCmd)
	return reloadCmd
}

// DaemonRestartCmd is "nexus daemon restart": it asks the running daemon to reload in place.
func (c *CLI) DaemonRestartCmd() *cobra.Command {
	var withJob bool
	restartCmd := &cobra.Command{Use: "restart", Short: "Restart the running daemon in place so updated DB config, engines, tools, and consensus take effect", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := apiclient.New(c.base()).JSON(cmd.Context(), http.MethodPost, fmt.Sprintf("/v1/daemon/restart?with_job=%t", withJob), nil, nil); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "restarting daemon in place")
			return nil
		}}
	restartCmd.Flags().BoolVar(&withJob, "with-job", false, "also stop any running step and restore the baseline before restarting")
	c.daemonCmd(restartCmd)
	return restartCmd
}

// LoadDaemon loads the scheduler's configuration for "nexus daemon". listen, when not empty,
// replaces every address in scheduler.listen. It reports whether the scheduler is enabled.
func (c *CLI) LoadDaemon(listen string) (bool, error) {
	cfg, err := config.Load(c.cfgPath)
	if err != nil {
		return false, err
	}
	c.listenFlag = listen
	useListenFlag(cfg, listen)
	c.cfg = cfg
	return cfg.Enabled, nil
}

// IsCloudBroker reports whether the configuration LoadDaemon loaded gives this node a
// cloud account: the metadata block must then be installed before any workload starts.
func (c *CLI) IsCloudBroker() bool { return c.cfg.IsCloudBroker() }

// AllowsLocalWorkloads reports whether the configuration LoadDaemon loaded lets this
// node run local workloads (scheduler.local_workloads, default true).
func (c *CLI) AllowsLocalWorkloads() bool { return c.cfg.AllowsLocalWorkloads() }

// AdvertisedTarget returns the configuration's advertise_address with the port of its first
// mtls_listen (or listen) address, after UseMTLSFlags; empty when advertise_address is unset.
func (c *CLI) AdvertisedTarget() string {
	if c.cfg == nil {
		return ""
	}
	return c.cfg.AdvertisedTarget()
}

// Stateless reports whether the configuration file makes this node a stateless broker
// (scheduler.stateless), and refuses one whose other options need the disk. It writes nothing,
// so the command line calls it before it opens its log.
func (c *CLI) Stateless() (bool, error) {
	cfg, err := config.Load(c.cfgPath)
	if err != nil {
		return false, err
	}
	return cfg.IsStateless(), cfg.CheckStateless()
}

// CheckDaemon checks the configuration LoadDaemon loaded and creates the data directory: what
// must hold before anything starts. A stateless broker has no data directory.
func (c *CLI) CheckDaemon() error {
	if err := c.cfg.ValidateBootstrap(c.ConfigPath()); err != nil {
		return err
	}
	if c.cfg.IsStateless() {
		return nil
	}
	return config.InitDirs()
}

// DaemonOptions mirrors daemon.Options for callers mounting unified routes/MCP tools.
type DaemonOptions = daemon.Options

// HiveClientCredentials are the Hive service identity files DaemonOptions.HiveClient takes.
type HiveClientCredentials = hivedir.Credentials

// RunDaemon runs the scheduler until ctx ends or it is asked to stop (nexus daemon stop): then
// it returns nil.
func (c *CLI) RunDaemon(ctx context.Context) error {
	return daemon.RunWithOptions(ctx, c.cfg, c.version, DaemonOptions{ConfigPath: c.ConfigPath(), Overrides: c.applyFlags})
}

// RunDaemonWithOptions runs the scheduler with additional HTTP routes and MCP tools on its listener.
func (c *CLI) RunDaemonWithOptions(ctx context.Context, opts DaemonOptions) error {
	if opts.ConfigPath == "" {
		opts.ConfigPath = c.ConfigPath()
	}
	if opts.Overrides == nil {
		opts.Overrides = c.applyFlags
	}
	return daemon.RunWithOptions(ctx, c.cfg, c.version, opts)
}

// WatchParent is ctx, cancelled when the process the test-only NEXUS_EXIT_WITH_PARENT names
// is gone.
func WatchParent(ctx context.Context) context.Context { return daemon.WatchParentFromEnv(ctx) }

// UseMTLSFlags applies daemon --mtls-listen and --mtls-san-suffix after LoadDaemon. Non-empty
// addrs replace scheduler.mtls_listen (dedicated mutual-TLS listeners beside listen); a
// non-empty sanSuffix replaces scheduler.auth.mtls.san_suffix.
func (c *CLI) UseMTLSFlags(addrs []string, sanSuffix string) {
	if c.cfg == nil {
		return
	}
	c.mtlsListenFlag, c.mtlsSANFlag = append([]string(nil), addrs...), sanSuffix
	useMTLSFlags(c.cfg, addrs, sanSuffix)
}

// applyFlags applies every daemon command-line override (--scheduler-listen, --mtls-listen,
// --mtls-san-suffix) to cfg: a reload applies them to the config it reads, as at start.
func (c *CLI) applyFlags(cfg *config.Config) {
	useListenFlag(cfg, c.listenFlag)
	useMTLSFlags(cfg, c.mtlsListenFlag, c.mtlsSANFlag)
}

func useMTLSFlags(cfg *config.Config, addrs []string, sanSuffix string) {
	if len(addrs) > 0 {
		cfg.MTLSListen = append([]string(nil), addrs...)
	}
	if strings.TrimSpace(sanSuffix) != "" {
		if cfg.Auth == nil {
			cfg.Auth = &config.AuthConfig{}
		}
		if cfg.Auth.MTLS == nil {
			cfg.Auth.MTLS = &config.AuthMTLSConfig{}
		}
		cfg.Auth.MTLS.SANSuffix = strings.TrimSpace(sanSuffix)
	}
}

// useListenFlag applies daemon --scheduler-listen: one address, in place of every address in listen.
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
	if b == nil || cfg.IsStateless() {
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
	Enabled   bool              `json:"enabled"` // scheduler.enabled: nexus daemon runs the scheduler
	Warnings  []string          `json:"warnings"`
	Info      []string          `json:"info"`
	Paths     map[string]string `json:"paths"`
	Listen    string            `json:"listen"`     // the primary address (the first)
	ListenAll []string          `json:"listen_all"` // every address, the primary first
}

// checkPathOrder is the order the human "config check" output lists the resolved paths in.
var checkPathOrder = []string{"db", "db_wal", "db_shm", "results_root", "baseline_backup", "states_seed_dir"}

// fleetVerbs are the verbs that take --machine all, by their path from the root.
var fleetVerbs = map[string]bool{"list": true, "status": true, "resources": true, "usage": true}

// selectMachines resolves --machine, --url, NEXUS_SCHEDULER__URL and machines.yaml into the one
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
	sel := apiclient.Selection{URLFlag: urlFlag, MachineArg: machineFlag, EnvURL: os.Getenv("NEXUS_SCHEDULER__URL"), ConfigURL: cfg.URL,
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

// PolicyCommands returns the nexus policy subcommands that talk to the daemon's shared
// policy API ("group" and "rule"), wired to the client flags and configuration.
func (c *CLI) PolicyCommands() []*cobra.Command {
	cmds := client.SharedPolicyCommands(c.base)
	for _, cmd := range cmds {
		c.clientCmd(cmd)
	}
	return cmds
}
