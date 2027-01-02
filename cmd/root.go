// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/internal/cli/vmcli"
	"github.com/Work-Fort/Nexus/internal/config"
	schedcmd "github.com/Work-Fort/Nexus/scheduler/cmd"
)

// Version is set at build time via ldflags.
var Version string

// logFile holds the log file handle for cleanup on shutdown.
var logFile *os.File

// sched is the scheduler's part of the command line, mounted into rootCmd.
var sched *schedcmd.CLI

// rootCmd's hook is the VM service's: the scheduler's commands have their own (see
// schedcmd.Mount), so it runs for daemon, export and import.
var rootCmd = &cobra.Command{
	Use:   "nexus",
	Short: "Nexus: a VM service and a cluster job scheduler",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if err := config.LoadConfig(sched.ConfigPath()); err != nil {
			return err
		}
		out, err := logOutput(cmd.Name())
		if err != nil {
			return err
		}
		return openLog(out)
	},
}

// Values of --log-output. auto: the file, except for a daemon without the VM service.
const (
	logAuto   = "auto"
	logStderr = "stderr"
	logToFile = "file"
	logBoth   = "both"
)

// logOutput decides where the command logs to ("" for the default logger, left as it is). It
// opens nothing: what a stateless broker may not have is refused here, before any file is.
func logOutput(command string) (string, error) {
	out, vm := config.GetString("log-output"), config.GetBool("vm-enabled")
	switch out {
	case "":
		out = logAuto
	case logAuto, logStderr, logToFile, logBoth:
	default:
		return "", fmt.Errorf("--log-output %q: use auto, stderr, file or both", out)
	}
	stateless, err := sched.Stateless()
	if err != nil && (stateless || command == "daemon") {
		return "", err
	}
	if stateless {
		if out == logToFile || out == logBoth {
			return "", fmt.Errorf("--log-output %s: %w", out, schedcmd.ErrStateless)
		}
		if command == "daemon" && vm {
			return "", fmt.Errorf("vm-enabled must be false: %w", schedcmd.ErrStateless)
		}
		return logStderr, nil
	}
	if out == logAuto {
		if command == "daemon" && !vm {
			return "", nil // the VM service is off: it gets no directories and no log file
		}
		return logToFile, nil
	}
	return out, nil
}

// openLog sets the VM service's logger up; only logToFile and logBoth touch the disk.
func openLog(out string) error {
	if out == "" {
		return nil
	}
	toFile := out == logToFile || out == logBoth
	if toFile {
		if err := config.InitDirs(); err != nil {
			return err
		}
	}
	ll := config.GetString("log-level")
	if ll == "disabled" {
		log.SetOutput(io.Discard)
		return nil
	}

	var level log.Level
	switch ll {
	case "debug":
		level = log.DebugLevel
	case "info":
		level = log.InfoLevel
	case "warn":
		level = log.WarnLevel
	case "error":
		level = log.ErrorLevel
	default:
		level = log.DebugLevel
	}

	var w io.Writer = os.Stderr
	if toFile {
		logPath := filepath.Join(config.GlobalPaths.StateDir, "debug.log")
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("open log file: %w", err)
		}
		logFile, w = f, f
		if out == logBoth {
			w = io.MultiWriter(f, os.Stderr)
		}
	}
	log.SetDefault(log.NewWithOptions(w, log.Options{
		ReportTimestamp: true,
		TimeFormat:      "2006-01-02T15:04:05.000Z07:00",
		Level:           level,
		ReportCaller:    true,
		Formatter:       log.JSONFormatter,
	}))
	return nil
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}
}

func init() {
	config.Init()

	// No -l: on the scheduler's commands -l is --selector.
	rootCmd.PersistentFlags().String("log-level", "debug", "VM service log level: disabled, debug, info, warn, error")
	rootCmd.PersistentFlags().String("log-output", logAuto, "VM service log output: auto (the log file, unless a daemon runs without the VM service), stderr, file, both")

	if err := config.BindFlags(rootCmd.PersistentFlags()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}

	if Version == "" {
		Version = "dev"
	}
	rootCmd.Version = Version
	sched = schedcmd.Mount(rootCmd, Version)
	sched.SetLiveMetadataBlock(liveMetadataBlock)

	rootCmd.AddGroup(&cobra.Group{ID: "vm", Title: "VM commands:"})
	policyCmd := newPolicyCmd()
	policyCmd.AddCommand(sched.PolicyCommands()...)
	rootCmd.AddCommand(newDaemonCmd(), policyCmd, newKeyCmd(), newPodmanSandboxCmd(), newPodmanSandboxHoldCmd(), newSkillsCmd())
	for _, c := range []*cobra.Command{newExportCmd(), newImportCmd()} {
		c.GroupID = "vm"
		rootCmd.AddCommand(c)
	}
	vmRT := &vmcli.Runtime{Addr: "http://" + config.DefaultListenAddr}
	var vmAddr, vmTimeout, vmIdentity, vmCredsFile string
	var vmTLS config.ClientTLSOptions
	for _, c := range vmcli.NewCommands(vmRT) {
		c.GroupID = "vm"
		c.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
			tlsCfg, err := config.ResolveClientTLS(vmTLS)
			if err != nil {
				return err
			}
			vmRT.TLS = tlsCfg
			config.SetClientTLS(tlsCfg)
			creds, err := config.ResolveClientCredentials(config.DiscoveryOptions{
				CredentialsFile: vmCredsFile,
				Identity:        vmIdentity,
			})
			if err != nil {
				return err
			}
			vmRT.Token = creds.Token
			vmRT.Addr = config.ResolveDaemonAddr(cmd.Context(), vmAddr, creds.DaemonURLs, sched.ConfigPath(), vmRT.Addr)
			if vmTimeout != "" {
				d, err := time.ParseDuration(vmTimeout)
				if err != nil {
					return fmt.Errorf("invalid --vm-timeout %q: %w", vmTimeout, err)
				}
				vmRT.Timeout = d
			}
			return nil
		}
		c.PersistentFlags().StringVar(&vmAddr, "addr", "", "Nexus daemon HTTP URL (default http://"+config.DefaultListenAddr+")")
		c.PersistentFlags().StringVar(&vmTimeout, "vm-timeout", "", "HTTP request timeout")
		c.PersistentFlags().BoolVar(&vmRT.JSON, "json", false, "Output raw JSON")
		c.PersistentFlags().StringVar(&vmIdentity, "identity", "", "client identity name under .nexus/identities/<name> or $XDG_CONFIG_HOME/nexus/identities/<name>")
		c.PersistentFlags().StringVar(&vmCredsFile, "credentials-file", "", "path to Bearer token/nxk_ key file")
		c.PersistentFlags().StringVar(&vmTLS.CertFile, "client-cert", "", "mutual-TLS client certificate PEM (env "+config.EnvClientCert+")")
		c.PersistentFlags().StringVar(&vmTLS.KeyFile, "client-key", "", "mutual-TLS client private key PEM (env "+config.EnvClientKey+")")
		c.PersistentFlags().StringVar(&vmTLS.CAFile, "ca-cert", "", "CA certificate PEM that signed the daemon's certificate (env "+config.EnvCACert+")")
		rootCmd.AddCommand(c)
	}
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
}
