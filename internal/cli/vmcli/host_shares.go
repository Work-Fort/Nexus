// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

func newHostSharesCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "host-shares",
		Short: "List the host shares this node offers and which you may attach",
		Long: `List the host shares in the node's configuration: rw (VMs can write to the
host directory) or ro, the path in the VM, and whether you may attach it. A
restricted share needs the host-share:attach permission for it; when a
share_scope limits you to some subpaths, they are listed as <share>/<subpath>.
Attaching any share also needs vm:launch on the VM. Host paths are never shown.`,
		Example: `  nexus host-shares
  nexus host-shares --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			shares, err := rt.client().ListHostShares(cmd.Context())
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(shares)
			}
			return printHostShares(cmd.OutOrStdout(), shares)
		},
	}
}

func printHostShares(out io.Writer, shares []client.HostShare) error {
	if len(shares) == 0 {
		_, err := fmt.Fprintln(out, "No host shares configured")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tMODE\tPATH\tATTACH\tATTACHABLE")
	for _, sh := range shares {
		mode := "ro"
		if sh.Writable {
			mode = "rw"
		}
		var attach []string
		if sh.AutoAttach {
			attach = append(attach, "auto")
		}
		switch {
		case sh.SubpathsOnly:
			attach = append(attach, "subpaths-only")
		case sh.AllowSubpaths:
			attach = append(attach, "subpaths")
		}
		if sh.Restricted {
			attach = append(attach, "restricted")
		}
		if len(attach) == 0 {
			attach = []string{"-"}
		}
		attachable := "no"
		switch {
		case len(sh.AttachableSubpaths) > 0:
			subs := make([]string, len(sh.AttachableSubpaths))
			for i, sub := range sh.AttachableSubpaths {
				subs[i] = sh.Name + "/" + sub
			}
			attachable = strings.Join(subs, ",")
		case sh.Attachable:
			attachable = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", sh.Name, mode, sh.ContainerPath, strings.Join(attach, ","), attachable)
	}
	return w.Flush()
}
