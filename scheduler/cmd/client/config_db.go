// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func readInputFileOrStdin(cmd *cobra.Command, path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4<<20))
	}
	return os.ReadFile(path)
}

// ConfigCommands returns subcommands mounted under `nexus config` that talk to a
// running daemon's SQLite configuration API.
func ConfigCommands(base func() string) []*cobra.Command {
	show := &cobra.Command{
		Use:   "show",
		Short: "Show dynamic configuration (tools, engines, cluster.links, baseline, gpu_clocks) stored in SQLite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/config", nil)
			if err != nil {
				return err
			}
			var pretty bytes.Buffer
			if json.Indent(&pretty, b, "", "  ") == nil {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), pretty.String())
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	var overwrite bool
	importCmd := &cobra.Command{
		Use:   "import FILE",
		Short: "Import tools, engines, cluster.links, baseline, and gpu_clocks from YAML (config.yaml) or JSON into SQLite",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readInputFileOrStdin(cmd, args[0])
			if err != nil {
				return err
			}
			trimmed := bytes.TrimSpace(raw)
			var snap domain.DBConfigSnapshot
			if strings.HasSuffix(strings.ToLower(args[0]), ".json") || bytes.HasPrefix(trimmed, []byte("{")) {
				if err := json.Unmarshal(trimmed, &snap); err != nil {
					return fmt.Errorf("parse JSON config snapshot: %w", err)
				}
			} else {
				snap, err = config.SnapshotFromYAML(raw)
				if err != nil {
					return err
				}
			}
			reqBody, err := json.Marshal(struct {
				domain.DBConfigSnapshot
				Overwrite bool `json:"overwrite"`
			}{
				DBConfigSnapshot: snap,
				Overwrite:        overwrite,
			})
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/config/import", reqBody)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}
	importCmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace existing DB config sections instead of refusing duplicates")

	toolCmd := namedDBConfigCmd(base, "tool", "Manage allowlisted tools in SQLite config", "/v1/config/tools", "tools")
	engineCmd := namedDBConfigCmd(base, "engine", "Manage model-server engines in SQLite config", "/v1/config/engines", "engines")
	linksCmd := sectionDBConfigCmd(base, "cluster-links", "Get or set cluster.links in SQLite config", "/v1/config/cluster-links")
	baseCmd := sectionDBConfigCmd(base, "baseline", "Get or set baseline server settings in SQLite config", "/v1/config/baseline")
	gpuCmd := sectionDBConfigCmd(base, "gpu-clocks", "Get or set gpu_clocks plugin settings in SQLite config", "/v1/config/gpu-clocks")
	clusterCmd := sectionDBConfigCmd(base, "cluster", "Get or set cluster configuration in SQLite config", "/v1/config/cluster")
	peersCmd := sectionDBConfigCmd(base, "peers", "Get or set peers configuration in SQLite config", "/v1/config/peers")
	listenCmd := sectionDBConfigCmd(base, "listen", "Get or set listener addresses in SQLite config", "/v1/config/listen")
	buildsCmd := sectionDBConfigCmd(base, "builds", "Get or set builds profiles & settings in SQLite config", "/v1/config/builds")
	memoryCmd := sectionDBConfigCmd(base, "memory", "Get or set memory capacity & pools in SQLite config", "/v1/config/memory")
	execCmd := sectionDBConfigCmd(base, "exec", "Get or set the VM exec limits (max_input_bytes, max_output_bytes, max_message_bytes) in SQLite config", "/v1/config/exec")

	return []*cobra.Command{show, importCmd, toolCmd, engineCmd, linksCmd, baseCmd, gpuCmd, clusterCmd, peersCmd, listenCmd, buildsCmd, memoryCmd, execCmd}
}

func namedDBConfigCmd(base func() string, use, short, apiPath, listField string) *cobra.Command {
	root := &cobra.Command{Use: use, Short: short}

	list := &cobra.Command{
		Use:   "list",
		Short: "List " + listField + " stored in SQLite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, apiPath, nil)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	set := &cobra.Command{
		Use:   "set NAME FILE",
		Short: "Create or update one entry from a JSON file (- reads standard input)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readInputFileOrStdin(cmd, args[1])
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPut, apiPath+"/"+url.PathEscape(args[0]), bytes.TrimSpace(raw))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	del := &cobra.Command{
		Use:   "delete NAME",
		Short: "Delete one entry from SQLite config",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodDelete, apiPath+"/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	root.AddCommand(list, set, del)
	return root
}

func sectionDBConfigCmd(base func() string, use, short, apiPath string) *cobra.Command {
	root := &cobra.Command{Use: use, Short: short}

	get := &cobra.Command{
		Use:   "get",
		Short: "Read the stored JSON section",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, apiPath, nil)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	set := &cobra.Command{
		Use:   "set FILE",
		Short: "Set the stored JSON section from FILE (- reads standard input)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readInputFileOrStdin(cmd, args[0])
			if err != nil {
				return err
			}
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPut, apiPath, bytes.TrimSpace(raw))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
			return err
		},
	}

	root.AddCommand(get, set)
	return root
}
