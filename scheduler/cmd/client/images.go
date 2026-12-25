// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func imageCmd(base func() string) *cobra.Command {
	root := &cobra.Command{
		Use:   "image",
		Short: "List, pull, import, and peer-sync container images through the Nexus daemon",
	}

	var listJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List container images stored on the daemon host",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/images", nil)
			if err != nil {
				return err
			}
			if listJSON {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
				return err
			}
			var doc struct {
				Images []domain.ImageInfo `json:"images"`
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "REF\tID\tSIZE\tCREATED")
			for _, im := range doc.Images {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", im.Ref, im.ID, humanBytes(im.SizeBytes), im.CreatedAt)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&listJSON, "json", false, "print raw JSON")

	var pullAsync, pullJSON bool
	pull := &cobra.Command{
		Use:   "pull REF",
		Short: "Pull a container image via the Nexus daemon",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			body, _ := json.Marshal(map[string]any{"ref": args[0], "async": pullAsync})
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/images/pull", body)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, pullJSON, func() string {
				if pullAsync {
					var t domain.ImageTask
					if json.Unmarshal(b, &t) == nil && t.ID != "" {
						return fmt.Sprintf("task %s (%s): %s %s", t.ID, t.Status, t.Op, t.Ref)
					}
				}
				var res domain.ImagePullResult
				if json.Unmarshal(b, &res) == nil && res.Ref != "" {
					return fmt.Sprintf("pulled %s (%s) from %s", res.Ref, res.ID, res.Source)
				}
				return strings.TrimSpace(string(b))
			})
		},
	}
	pull.Flags().BoolVar(&pullAsync, "async", false, "run pull in background and print task ID")
	pull.Flags().BoolVar(&pullJSON, "json", false, "print raw JSON")

	var importJSON bool
	importCmd := &cobra.Command{
		Use:   "import FILE|-",
		Short: "Load an OCI or Docker image archive into the daemon host's image store",
		Long: `Load an uncompressed OCI or Docker image archive (from "podman save",
"docker save" or "buildah push oci-archive:...") into the daemon host's image
store. "-" reads the archive from standard input.

The call uses the client's usual connection settings (client certificate,
token), so no raw certificates are passed to curl. It needs image:import or
node:admin; an image_scope limits image:import to some repositories, and
then every image in the archive must have a full name in one of them.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var src io.Reader = cmd.InOrStdin()
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()
				src = f
			}
			b, err := api.New(base()).Upload(cmd.Context(), http.MethodPost, "/v1/images/import", "application/x-tar", src)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, importJSON, func() string {
				var res domain.ImagePullResult
				if json.Unmarshal(b, &res) == nil && res.Ref != "" {
					return fmt.Sprintf("imported %s (%s)", res.Ref, res.ID)
				}
				return strings.TrimSpace(string(b))
			})
		},
	}
	importCmd.Flags().BoolVar(&importJSON, "json", false, "print raw JSON")

	var syncPeer, syncLink string
	var syncAsync, syncJSON bool
	syncCmd := &cobra.Command{
		Use:   "sync REF",
		Short: "Stream a container image from a configured peer over cluster.links",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(syncPeer) == "" {
				return fmt.Errorf("--from PEER is required")
			}
			body, _ := json.Marshal(map[string]any{
				"ref":   args[0],
				"peer":  syncPeer,
				"link":  syncLink,
				"async": syncAsync,
			})
			b, err := api.New(base()).Do(cmd.Context(), http.MethodPost, "/v1/images/sync", body)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, syncJSON, func() string {
				if syncAsync {
					var t domain.ImageTask
					if json.Unmarshal(b, &t) == nil && t.ID != "" {
						return fmt.Sprintf("task %s (%s): sync %s from %s", t.ID, t.Status, t.Ref, t.Peer)
					}
				}
				var res domain.ImagePullResult
				if json.Unmarshal(b, &res) == nil && res.Ref != "" {
					return fmt.Sprintf("synced %s (%s) from %s", res.Ref, res.ID, res.Source)
				}
				return strings.TrimSpace(string(b))
			})
		},
	}
	syncCmd.Flags().StringVar(&syncPeer, "from", "", "peer name from peers.list (required)")
	syncCmd.Flags().StringVar(&syncLink, "link", "", "optional link name in cluster.links")
	syncCmd.Flags().BoolVar(&syncAsync, "async", false, "run sync in background and print task ID")
	syncCmd.Flags().BoolVar(&syncJSON, "json", false, "print raw JSON")

	var tasksJSON bool
	tasks := &cobra.Command{
		Use:   "tasks",
		Short: "List background image pull and sync tasks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/images/tasks", nil)
			if err != nil {
				return err
			}
			if tasksJSON {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(b)))
				return err
			}
			var doc struct {
				Tasks []domain.ImageTask `json:"tasks"`
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tOP\tSTATUS\tREF\tPEER\tERROR")
			for _, t := range doc.Tasks {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Op, t.Status, t.Ref, t.Peer, t.Error)
			}
			return tw.Flush()
		},
	}
	tasks.Flags().BoolVar(&tasksJSON, "json", false, "print raw JSON")

	var taskJSON bool
	task := &cobra.Command{
		Use:   "task ID",
		Short: "Inspect one background image pull or sync task",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := api.New(base()).Do(cmd.Context(), http.MethodGet, "/v1/images/tasks/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, taskJSON, func() string {
				var t domain.ImageTask
				if json.Unmarshal(b, &t) == nil && t.ID != "" {
					if t.Error != "" {
						return fmt.Sprintf("task %s: %s (%s %s): %s", t.ID, t.Status, t.Op, t.Ref, t.Error)
					}
					return fmt.Sprintf("task %s: %s (%s %s)", t.ID, t.Status, t.Op, t.Ref)
				}
				return strings.TrimSpace(string(b))
			})
		},
	}
	task.Flags().BoolVar(&taskJSON, "json", false, "print raw JSON")

	root.AddCommand(list, pull, importCmd, syncCmd, tasks, task)
	return root
}
