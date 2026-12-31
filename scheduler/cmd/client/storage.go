// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/spf13/cobra"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

const storageUsagePath = "/v1/storage/usage"

// storageUsageRow is one category of "nexus storage usage"; nil is unknown.
type storageUsageRow struct {
	Category string `json:"category"`
	Count    *int   `json:"count"`
	Bytes    *int64 `json:"bytes"`
}

// storageUsageRows adds the buckets of u up by category. VM root filesystems
// are not measured by the daemon, so their bytes are unknown; vms is their
// number, nil when unknown.
func storageUsageRows(u *commonv1.StorageUsage, vms *int) []storageUsageRow {
	reason := u.GetIncompleteReason()
	unread := reason == commonv1.StorageIncompleteReason_STORAGE_INCOMPLETE_REASON_STORAGE_UNAVAILABLE
	stale := reason == commonv1.StorageIncompleteReason_STORAGE_INCOMPLETE_REASON_STALE
	sum := func(category, kind string, unknown bool) storageUsageRow {
		n, bytes, known := 0, int64(0), true
		for _, b := range u.GetBuckets() {
			if b.GetKind() != kind {
				continue
			}
			n++
			bytes += b.GetLiveBytes()
			known = known && b.LiveBytes != nil
		}
		row := storageUsageRow{Category: category}
		if n == 0 && unknown {
			return row // nothing could be read: unknown, never 0
		}
		row.Count = &n
		if known {
			row.Bytes = &bytes
		}
		return row
	}
	return []storageUsageRow{
		sum("Jobs", "artifact", unread),
		{Category: "VMs", Count: vms},
		sum("Drives", "drive", unread || stale),
	}
}

func storageCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{Use: "storage", Short: "Show storage usage and manage the shared NFS mounts"}

	var usageJSON bool
	usage := &cobra.Command{
		Use:   "usage",
		Short: "Show what jobs, VMs and drives you may read hold on this node's disks",
		Long: "Show how many job artifacts, VMs and drives you may read there are on this node, and\n" +
			"what they hold on disk; - means it is not known. A drive counts with its snapshots.\n" +
			"--json prints the buckets as the API gives them, all pages in one.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var all *commonv1.StorageUsage
			for token := ""; ; {
				q := url.Values{"page_size": {"500"}}
				if token != "" {
					q.Set("page_token", token)
				}
				b, err := c().Do(cmd.Context(), http.MethodGet, storageUsagePath+"?"+q.Encode(), nil)
				if err != nil {
					return err
				}
				page := &commonv1.StorageUsage{}
				if err := wire.Unmarshal(b, page); err != nil {
					return fmt.Errorf("storage usage: the answer is not understood: %w", err)
				}
				token = page.GetNextPageToken()
				page.NextPageToken = ""
				if all == nil {
					all = page
				} else {
					all.Buckets = append(all.Buckets, page.GetBuckets()...)
				}
				if token == "" {
					break
				}
			}
			if usageJSON {
				b, err := wire.Marshal(all)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return err
			}
			var vms *int
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/vms", nil)
			var apiErr *api.APIError
			switch {
			case err == nil:
				var list []struct{}
				if err := json.Unmarshal(b, &list); err != nil {
					return fmt.Errorf("vms: the answer is not understood: %w", err)
				}
				n := len(list)
				vms = &n
			case !errors.As(err, &apiErr): // an answer (no VM service, no access) leaves it unknown
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "CATEGORY\tCOUNT\tUSED")
			for _, r := range storageUsageRows(all, vms) {
				count, used := "-", "-"
				if r.Count != nil {
					count = strconv.Itoa(*r.Count)
				}
				if r.Bytes != nil {
					used = humanBytes(*r.Bytes)
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", r.Category, count, used)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if all.GetIncompleteReason() == commonv1.StorageIncompleteReason_STORAGE_INCOMPLETE_REASON_STALE {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "Some drive sizes are out of date while filesystem quotas rescan.")
				return err
			}
			return nil
		},
	}
	usage.Flags().BoolVar(&usageJSON, "json", false, "print the answer as JSON")

	nfs := &cobra.Command{Use: "nfs", Short: "List, mount and unmount the configured NFS mounts"}
	printMounts := func(cmd *cobra.Command, b []byte, asJSON bool) error {
		return writeJSONOrLine(cmd, b, asJSON, func() string {
			var out struct {
				Mounts []rootdomain.NFSMountStatus `json:"mounts"`
			}
			if err := json.Unmarshal(b, &out); err != nil {
				return strings.TrimSpace(string(b))
			}
			var sb strings.Builder
			w := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tMOUNT POINT\tTRANSPORT\tSTATUS\tSOURCE")
			for _, m := range out.Mounts {
				status := "not mounted"
				switch {
				case m.Mounted:
					status = "mounted"
				case m.Error != "":
					status = m.Error
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.Name, m.MountPoint, orDash(m.ActiveTransport), status, orDash(m.Source))
			}
			_ = w.Flush() // a strings.Builder never fails
			return strings.TrimRight(sb.String(), "\n")
		})
	}
	var listJSON, mountJSON, unmountJSON, lazy bool
	nfsList := &cobra.Command{
		Use: "list", Short: "List the NFS mounts and their state", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/storage/nfs", nil)
			if err != nil {
				return err
			}
			return printMounts(cmd, b, listJSON)
		},
	}
	nfsMount := &cobra.Command{
		Use: "mount NAME", Short: "Mount a configured NFS mount", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, _ := json.Marshal(map[string]string{"name": args[0]})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/storage/nfs/mount", payload)
			if err != nil {
				return err
			}
			return printMounts(cmd, b, mountJSON)
		},
	}
	nfsUnmount := &cobra.Command{
		Use: "unmount NAME", Short: "Unmount an NFS mount", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, _ := json.Marshal(map[string]any{"name": args[0], "lazy": lazy})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/storage/nfs/unmount", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, unmountJSON, func() string { return "unmounted " + args[0] })
		},
	}
	nfsList.Flags().BoolVar(&listJSON, "json", false, "print the answer as JSON")
	nfsMount.Flags().BoolVar(&mountJSON, "json", false, "print the answer as JSON")
	nfsUnmount.Flags().BoolVar(&unmountJSON, "json", false, "print the answer as JSON")
	nfsUnmount.Flags().BoolVar(&lazy, "lazy", false, "detach it now and clean up once nothing uses it")
	nfs.AddCommand(nfsList, nfsMount, nfsUnmount)

	root.AddCommand(usage, nfs)
	return root
}

// nodeMemberCmd is "nexus node member": the cluster's voters, witnesses and non-voters.
func nodeMemberCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{Use: "member", Short: "List, add and remove cluster members"}

	var listJSON bool
	list := &cobra.Command{
		Use: "list", Short: "List the cluster's members", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/cluster/state", nil)
			if err != nil {
				return err
			}
			var st struct {
				Nodes []rootdomain.ClusterNodeRecord `json:"nodes"`
			}
			if err := json.Unmarshal(b, &st); err != nil {
				return fmt.Errorf("cluster state: the answer is not understood: %w", err)
			}
			if listJSON {
				if st.Nodes == nil {
					st.Nodes = []rootdomain.ClusterNodeRecord{}
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(st.Nodes)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "ID\tRAFT ID\tROLE\tADDRESS\tSTATUS")
			for _, m := range st.Nodes {
				status := "ready"
				switch {
				case m.Draining:
					status = "cordoned, draining"
				case m.Cordoned:
					status = "cordoned"
				case m.Ephemeral:
					status = "ephemeral"
				}
				_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", m.ID, m.RaftID, m.Role, orDash(m.Addr), status)
			}
			return w.Flush()
		},
	}
	list.Flags().BoolVar(&listJSON, "json", false, "print the members as JSON")

	var role string
	var addJSON, removeJSON bool
	add := &cobra.Command{
		Use: "add ID ADDRESS", Short: "Add a member to the cluster", Args: cobra.ExactArgs(2),
		Example: "  nexus node member add node-3 https://10.0.0.3:8377 --role voter",
		RunE: func(cmd *cobra.Command, args []string) error {
			switch role {
			case "voter", "witness", "non_voter":
			default:
				return fmt.Errorf("invalid --role %q: expected voter, witness or non_voter", role)
			}
			payload, _ := json.Marshal(map[string]string{"id": args[0], "addr": args[1], "role": role})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/cluster/members", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, addJSON, func() string { return "added member " + args[0] + " (" + role + ")" })
		},
	}
	add.Flags().StringVar(&role, "role", "voter", "voter, witness or non_voter")
	add.Flags().BoolVar(&addJSON, "json", false, "print the answer as JSON")
	remove := &cobra.Command{
		Use: "remove ID", Short: "Remove a member from the cluster", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := c().Do(cmd.Context(), http.MethodDelete, "/v1/cluster/members/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, removeJSON, func() string { return "removed member " + args[0] })
		},
	}
	remove.Flags().BoolVar(&removeJSON, "json", false, "print the answer as JSON")

	root.AddCommand(list, add, remove)
	return root
}
