// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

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
		if cmd.Name() == "daemon" && !viper.GetBool("vm-enabled") {
			return nil // the VM service is off: it gets no directories and no log file
		}
		if err := config.InitDirs(); err != nil {
			return err
		}

		ll := viper.GetString("log-level")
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

		logPath := filepath.Join(config.GlobalPaths.StateDir, "debug.log")
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("open log file: %w", err)
		}
		logFile = f

		logger := log.NewWithOptions(f, log.Options{
			ReportTimestamp: true,
			TimeFormat:      "2006-01-02T15:04:05.000Z07:00",
			Level:           level,
			ReportCaller:    true,
			Formatter:       log.JSONFormatter,
		})
		log.SetDefault(logger)

		return nil
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}
}

func init() {
	config.InitViper()

	// No -l: on the scheduler's commands -l is --selector.
	rootCmd.PersistentFlags().String("log-level", "debug", "VM service log level: disabled, debug, info, warn, error")

	if err := config.BindFlags(rootCmd.PersistentFlags()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}

	if Version == "" {
		Version = "dev"
	}
	rootCmd.Version = Version
	sched = schedcmd.Mount(rootCmd, Version)

	rootCmd.AddGroup(&cobra.Group{ID: "vm", Title: "VM commands:"})
	rootCmd.AddCommand(newDaemonCmd())
	for _, c := range []*cobra.Command{newExportCmd(), newImportCmd()} {
		c.GroupID = "vm"
		rootCmd.AddCommand(c)
	}
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
}
