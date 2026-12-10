// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

func newDriveCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "drive",
		Short: "Manage persistent data drives",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List drives",
			RunE: func(cmd *cobra.Command, _ []string) error {
				drives, err := rt.client().ListDrives(cmd.Context())
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(drives)
				}
				w := newTabWriter()
				fmt.Fprintln(w, "ID\tNAME\tSIZE\tMOUNT_PATH\tVM")
				for _, d := range drives {
					vmID := ""
					if d.VMID != nil {
						vmID = *d.VMID
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, formatBytes(d.SizeBytes), d.MountPath, vmID)
				}
				flushTabWriter(w)
				return nil
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get drive details",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				d, err := rt.client().GetDrive(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(d)
				}
				w := newTabWriter()
				fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nSize:\t%s\nMount Path:\t%s\n", d.ID, d.Name, formatBytes(d.SizeBytes), d.MountPath)
				vmID := ""
				if d.VMID != nil {
					vmID = *d.VMID
				}
				fmt.Fprintf(w, "VM:\t%s\nCreated:\t%s\n", vmID, d.CreatedAt)
				flushTabWriter(w)
				return nil
			},
		},
		newDriveCreateCmd(rt),
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a drive",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DeleteDrive(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Deleted")
				return nil
			},
		},
		newDriveAttachCmd(rt),
		&cobra.Command{
			Use:   "detach <id>",
			Short: "Detach a drive from its VM",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DetachDrive(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Detached")
				return nil
			},
		},
	)
	return cmd
}

func newDeviceCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "device",
		Short: "Manage host device mappings",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List devices",
			RunE: func(cmd *cobra.Command, _ []string) error {
				devices, err := rt.client().ListDevices(cmd.Context())
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(devices)
				}
				w := newTabWriter()
				fmt.Fprintln(w, "ID\tNAME\tHOST_PATH\tCONTAINER_PATH\tPERMS\tVM")
				for _, d := range devices {
					vmID := ""
					if d.VMID != nil {
						vmID = *d.VMID
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, d.HostPath, d.ContainerPath, d.Permissions, vmID)
				}
				flushTabWriter(w)
				return nil
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get device details",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				d, err := rt.client().GetDevice(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(d)
				}
				w := newTabWriter()
				fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nHost Path:\t%s\nContainer Path:\t%s\nPermissions:\t%s\nGID:\t%d\n",
					d.ID, d.Name, d.HostPath, d.ContainerPath, d.Permissions, d.GID)
				vmID := ""
				if d.VMID != nil {
					vmID = *d.VMID
				}
				fmt.Fprintf(w, "VM:\t%s\nCreated:\t%s\n", vmID, d.CreatedAt)
				flushTabWriter(w)
				return nil
			},
		},
		newDeviceCreateCmd(rt),
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a device",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DeleteDevice(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Deleted")
				return nil
			},
		},
		newDeviceAttachCmd(rt),
		&cobra.Command{
			Use:   "detach <id>",
			Short: "Detach a device from its VM",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DetachDevice(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Detached")
				return nil
			},
		},
	)
	return cmd
}

func newTemplateCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "template",
		Short: "Manage provisioning templates",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List templates",
			RunE: func(cmd *cobra.Command, _ []string) error {
				templates, err := rt.client().ListTemplates(cmd.Context())
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(templates)
				}
				w := newTabWriter()
				fmt.Fprintln(w, "ID\tNAME\tDISTRO")
				for _, t := range templates {
					fmt.Fprintf(w, "%s\t%s\t%s\n", t.ID, t.Name, t.Distro)
				}
				flushTabWriter(w)
				return nil
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get template details",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				t, err := rt.client().GetTemplate(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(t)
				}
				w := newTabWriter()
				fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nDistro:\t%s\nCreated:\t%s\nUpdated:\t%s\nScript:\t%s\n",
					t.ID, t.Name, t.Distro, t.CreatedAt, t.UpdatedAt, t.Script)
				flushTabWriter(w)
				return nil
			},
		},
		newTemplateCreateCmd(rt),
		newTemplateUpdateCmd(rt),
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a template",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DeleteTemplate(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Deleted")
				return nil
			},
		},
	)
	return cmd
}

func newNetworkCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "network",
		Short: "Manage networking",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "reset",
		Short: "Reset network bridge and CNI state",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := rt.client().ResetNetwork(cmd.Context()); err != nil {
				return err
			}
			fmt.Println("Network reset")
			return nil
		},
	})
	return cmd
}

func newExecCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:                   "exec <vm> -- <cmd...>",
		Short:                 "Execute a command in a VM",
		Long:                  "Execute a command inside a running VM. Output is streamed to the terminal as it arrives.",
		Args:                  cobra.MinimumNArgs(1),
		DisableFlagsInUseLine: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			vmRef := args[0]
			cmdArgs := args[1:]
			if len(cmdArgs) == 0 {
				return fmt.Errorf("no command specified; use -- <cmd...>")
			}
			exitCode, err := rt.client().ExecStreamVM(cmd.Context(), vmRef, cmdArgs, os.Stdout, os.Stderr)
			if err != nil {
				return err
			}
			os.Exit(exitCode)
			return nil
		},
	}
}

func newEnvCmd(rt *Runtime) *cobra.Command {
	var clearFlag bool
	cmd := &cobra.Command{
		Use:   "env <vm> [KEY=VALUE ...]",
		Short: "Get or set VM environment variables",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			vmRef := args[0]
			if clearFlag {
				vm, err := rt.client().UpdateEnv(ctx, vmRef, map[string]string{})
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(vm)
				}
				fmt.Println("Environment cleared")
				return nil
			}
			if len(args) == 1 {
				vm, err := rt.client().GetVM(ctx, vmRef)
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(vm.Env)
				}
				if len(vm.Env) == 0 {
					fmt.Println("No environment variables set")
					return nil
				}
				for k, v := range vm.Env {
					fmt.Printf("%s=%s\n", k, v)
				}
				return nil
			}
			env := make(map[string]string)
			for _, arg := range args[1:] {
				k, v, ok := strings.Cut(arg, "=")
				if !ok {
					return fmt.Errorf("invalid env var %q (expected KEY=VALUE)", arg)
				}
				env[k] = v
			}
			vm, err := rt.client().UpdateEnv(ctx, vmRef, env)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			for k, v := range vm.Env {
				fmt.Printf("%s=%s\n", k, v)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearFlag, "clear", false, "Remove all environment variables")
	return cmd
}
