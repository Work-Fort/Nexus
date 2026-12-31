// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// newVMSnapshotCmd is "nexus vm snapshot": snapshots of a VM's root filesystem
// and its attached drives.
func newVMSnapshotCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "snapshot",
		Aliases: []string{"snapshots"},
		Short:   "Manage a VM's snapshots",
		Long: "A VM snapshot holds the VM's root filesystem and its attached drives, and is\n" +
			"deleted with the VM. The VM may not be running while one is taken or restored.\n" +
			"Taking and restoring need vm:launch on the VM and access to its drives;\n" +
			"deleting needs vm:delete.",
	}
	cmd.AddCommand(
		newVMSnapshotListCmd(rt),
		newVMSnapshotCreateCmd(rt),
		newVMSnapshotRestoreCmd(rt),
		newVMSnapshotDeleteCmd(rt),
	)
	return cmd
}

func newVMSnapshotListCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list <vm>",
		Short: "List a VM's snapshots",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			snaps, err := rt.client().ListVMSnapshots(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(snaps)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tCREATED")
			for _, s := range snaps {
				fmt.Fprintf(w, "%s\t%s\t%s\n", s.ID, s.Name, s.CreatedAt)
			}
			return w.Flush()
		},
	}
}

func newVMSnapshotCreateCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "create <vm> <name>",
		Short: "Take a snapshot of a VM that is not running",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := rt.client().CreateVMSnapshot(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(s)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created snapshot %s (%s)\n", s.Name, s.ID)
			return err
		},
	}
}

func newVMSnapshotRestoreCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "restore <vm> <snapshot>",
		Short: "Put a VM that is not running back to a snapshot",
		Long: "Put a VM back to a snapshot, named by its name or ID. The VM's root filesystem\n" +
			"and every attached drive are rolled back: what was written since is lost.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().RestoreVMSnapshot(cmd.Context(), args[0], args[1]); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Restored %s to snapshot %s\n", args[0], args[1])
			return err
		},
	}
}

func newVMSnapshotDeleteCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <vm> <snapshot>",
		Short: "Delete a VM's snapshot",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().DeleteVMSnapshot(cmd.Context(), args[0], args[1]); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Deleted snapshot %s of %s\n", args[1], args[0])
			return err
		},
	}
}
