// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/v2"
	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

// Version is set at build time via ldflags.
var Version string

var (
	apiClient *client.Client
	jsonFlag  bool
	ctlKoanf  = koanf.New(".")
)

func loadCTLConfig() {
	ctlKoanf = koanf.New(".")
	_ = ctlKoanf.Set("addr", "http://127.0.0.1:8377")
	_ = ctlKoanf.Set("timeout", (10 * time.Second).String())

	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		if home, err := os.UserHomeDir(); err == nil {
			configHome = filepath.Join(home, ".config")
		}
	}
	if configHome != "" {
		if raw, err := os.ReadFile(filepath.Join(configHome, "nexus", "nexusctl.toml")); err == nil {
			var parsed map[string]any
			if toml.Unmarshal(raw, &parsed) == nil {
				for k, v := range parsed {
					_ = ctlKoanf.Set(k, v)
				}
			}
		}
	}
	_ = ctlKoanf.Load(env.Provider("NEXUS_", ".", func(s string) string {
		if strings.HasPrefix(s, "NEXUS_SCHEDULER__") {
			return ""
		}
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, "NEXUS_")), "_", "-")
	}), nil)
}

var rootCmd = &cobra.Command{
	Use:   "nexusctl",
	Short: "Remote CLI for the Nexus daemon",
	PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
		addr := ctlKoanf.String("addr")
		if f := cmd.Flags().Lookup("addr"); f != nil && f.Changed {
			addr = f.Value.String()
		}
		timeout := ctlKoanf.Duration("timeout")
		if f := cmd.Flags().Lookup("timeout"); f != nil && f.Changed {
			if d, err := time.ParseDuration(f.Value.String()); err == nil {
				timeout = d
			}
		}
		apiClient = client.New(addr,
			client.WithHTTPClient(&http.Client{Timeout: timeout}),
		)
		return nil
	},
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	loadCTLConfig()

	rootCmd.PersistentFlags().String("addr", "", "Nexus daemon address (default http://127.0.0.1:8377)")
	rootCmd.PersistentFlags().Duration("timeout", 0, "HTTP request timeout (default 10s)")
	rootCmd.PersistentFlags().BoolVar(&jsonFlag, "json", false, "Output raw JSON")

	rootCmd.AddCommand(newVMCmd())
	// exec is registered under vm (nexusctl vm exec)
	rootCmd.AddCommand(newConsoleCmd())
	rootCmd.AddCommand(newDriveCmd())
	rootCmd.AddCommand(newDeviceCmd())
	rootCmd.AddCommand(newTemplateCmd())
	rootCmd.AddCommand(newNetworkCmd())
	rootCmd.AddCommand(newMCPBridgeCmd())

	if Version != "" {
		rootCmd.Version = Version
	} else {
		rootCmd.Version = "dev"
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}
