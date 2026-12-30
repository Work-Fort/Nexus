// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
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
				fmt.Fprintln(w, "ID\tNAME\tSIZE\tMOUNT_PATH\tVM\tMODE\tTIER")
				for _, d := range drives {
					vms, modes := driveAttachmentColumns(d)
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, formatBytes(d.SizeBytes), d.MountPath, vms, modes, driveTierColumn(d))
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
				fmt.Fprintf(w, "Owner:\t%s\nTags:\t%s\n", driveOwnerColumn(*d), strings.Join(d.Tags, ","))
				vms, modes := driveAttachmentColumns(*d)
				fmt.Fprintf(w, "VM:\t%s\nMode:\t%s\nTier:\t%s\nCreated:\t%s\n", vms, modes, driveTierColumn(*d), d.CreatedAt)
				fmt.Fprintf(w, "Snapshots:\t%d\nSnapshot Space:\t%s\n", d.SnapshotCount, formatBytes(d.SnapshotSpaceBytes))
				if d.SnapshotSpaceFull {
					fmt.Fprintln(w, "Warning:\tsnapshot space full: writes to the drive fail until an admin raises it or deletes snapshots")
				}
				flushTabWriter(w)
				return nil
			},
		},
		newDriveCreateCmd(rt),
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a drive",
			Long: "Delete a drive. Its drive snapshots are kept (they outlive the drive)\n" +
				"and still hold their space until retention or an admin removes them; the\n" +
				"command says how many remain and until when.",
			Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				c := rt.client()
				// The ID still finds the snapshots once the name is free again.
				driveID := args[0]
				if d, err := c.GetDrive(cmd.Context(), args[0]); err == nil {
					driveID = d.ID
				}
				if err := c.DeleteDrive(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Deleted")
				if note := remainingSnapshotsNote(cmd.Context(), c, driveID); note != "" {
					fmt.Println(note)
				}
				return nil
			},
		},
		newDriveAttachCmd(rt),
		newDriveCloneCmd(rt),
		newDriveDetachCmd(rt),
		newDriveResizeCmd(rt),
		newDrivePinHotCmd(rt),
		newDriveSetOwnerCmd(rt),
		newDriveStageHotCmd(rt),
		newDriveColdInitCmd(),
		newDriveSnapshotCmd(rt),
		newDriveScheduleCmd(rt),
		newDriveSnapshotSpaceCmd(rt),
	)
	return cmd
}

func newDriveDetachCmd(rt *Runtime) *cobra.Command {
	var vmRef string
	cmd := &cobra.Command{
		Use:   "detach <id>",
		Short: "Detach a drive from a VM",
		Long: "Detach a drive from a stopped VM. A drive attached to several VMs\n" +
			"needs --vm to say which one; the other VMs keep it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().DetachDriveFromVM(cmd.Context(), args[0], vmRef); err != nil {
				return err
			}
			fmt.Println("Detached")
			return nil
		},
	}
	cmd.Flags().StringVar(&vmRef, "vm", "", "VM (ID or name) to detach from; required when the drive is attached to several VMs")
	return cmd
}

func newDriveResizeCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "resize <id|name> <size>",
		Short: "Grow or shrink a drive",
		Long: "Change a drive's size (e.g. 20G), live: it may stay attached to running VMs.\n" +
			"Shrinking fails if the drive uses more than the new size, or if its usage\n" +
			"can't be measured. A cold drive can grow but not shrink.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := rt.client().ResizeDrive(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Drive %s is %s\n", d.Name, formatBytes(d.SizeBytes))
			return nil
		},
	}
}

func newDrivePinHotCmd(rt *Runtime) *cobra.Command {
	var unpin bool
	cmd := &cobra.Command{
		Use:   "pin-hot <id>",
		Short: "Keep a drive on the hot tier",
		Long: "Pin a drive on the hot tier so idle tiering never moves it, or release\n" +
			"it with --unpin. Pinning a cold drive does not stage it back immediately.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := rt.client().SetDrivePinHot(cmd.Context(), args[0], !unpin)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			if unpin {
				fmt.Println("Unpinned")
			} else {
				fmt.Println("Pinned")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&unpin, "unpin", false, "Let idle tiering move the drive to the cold tier again")
	return cmd
}

func newDriveStageHotCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "stage-hot <id>",
		Short: "Stage a cold drive back to the hot tier now",
		Long: "Receive a cold drive's stream back into a hot volume now, instead of when\n" +
			"it is next used. Does nothing to a hot drive. Stage every drive hot before\n" +
			"turning drive tiering off or downgrading the daemon.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := rt.client().StageDriveHot(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Drive %s is %s\n", d.Name, driveTierColumn(*d))
			return nil
		},
	}
}

func newDriveColdInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "cold-init <dir>",
		Short: "Mark a directory as the cold drive store",
		Long: "Write the marker file that makes an existing directory usable as the\n" +
			"daemon's cold-drives-dir. Run it on this machine, once, with the directory\n" +
			"mounted. The daemon never offloads into, or settles drives against, a\n" +
			"directory without the marker, so an unmounted network share is never\n" +
			"mistaken for an empty store. It does not create the directory.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := storage.InitPOSIXColdDriveStore(args[0]); err != nil {
				return err
			}
			fmt.Printf("Marked %s as a cold drive store\n", args[0])
			return nil
		},
	}
}

// driveTierColumn is a drive's tier, marked when it is pinned hot.
func driveTierColumn(d client.Drive) string {
	tier := d.Tier
	if tier == "" { // older daemon
		tier = "hot"
	}
	if d.PinHot {
		tier += " (pinned)"
	}
	return tier
}

// driveAttachmentColumns lists a drive's attached VMs and their mount modes
// ("ro" or "rw"), comma-separated in the same order; empty when detached.
func driveAttachmentColumns(d client.Drive) (vms, modes string) {
	atts := d.Attachments
	if len(atts) == 0 && d.VMID != nil { // older daemon
		atts = []client.DriveAttachment{{VMID: *d.VMID, ReadOnly: d.ReadOnly}}
	}
	ids := make([]string, len(atts))
	ms := make([]string, len(atts))
	for i, a := range atts {
		ids[i] = a.VMID
		ms[i] = "rw"
		if a.ReadOnly {
			ms[i] = "ro"
		}
	}
	return strings.Join(ids, ","), strings.Join(ms, ",")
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
		Short: "Manage virtual networks, isolation policies, and VPN status",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "reset",
			Short: "Reset network bridge and CNI state",
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := rt.client().ResetNetwork(cmd.Context()); err != nil {
					return err
				}
				fmt.Println("Network reset")
				return nil
			},
		},
		&cobra.Command{
			Use:   "list",
			Short: "List virtual networks",
			RunE: func(cmd *cobra.Command, _ []string) error {
				nets, err := rt.client().ListNetworks(cmd.Context())
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(nets)
				}
				w := newTabWriter()
				fmt.Fprintln(w, "ID\tNAME\tCIDR\tBRIDGE\tISOLATION\tVPN")
				for _, n := range nets {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%v\n", n.ID, n.Name, n.CIDR, n.BridgeName, n.Isolation, n.VPNExpose)
				}
				flushTabWriter(w)
				return nil
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get virtual network details",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				n, err := rt.client().GetNetwork(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(n)
				}
				w := newTabWriter()
				fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nCIDR:\t%s\nGateway:\t%s\nBridge:\t%s\nIsolation:\t%s\nVPN Expose:\t%v\nRules:\t%d\n",
					n.ID, n.Name, n.CIDR, n.Gateway, n.BridgeName, n.Isolation, n.VPNExpose, len(n.FirewallRules))
				flushTabWriter(w)
				return nil
			},
		},
		newNetworkCreateCmd(rt),
		newNetworkPolicyCmd(rt),
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a virtual network",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := rt.client().DeleteNetwork(cmd.Context(), args[0]); err != nil {
					return err
				}
				fmt.Println("Deleted")
				return nil
			},
		},
		&cobra.Command{
			Use:   "vpn-status",
			Short: "Show VPN provider status and advertised routes",
			RunE: func(cmd *cobra.Command, _ []string) error {
				st, err := rt.client().VPNStatus(cmd.Context())
				if err != nil {
					return err
				}
				if rt.JSON {
					return rt.printJSON(st)
				}
				w := newTabWriter()
				fmt.Fprintf(w, "Provider:\t%s\nConnected:\t%v\nInterface:\t%s\nNode IP:\t%s\nRoutes:\t%s\nDetail:\t%s\n",
					st.Provider, st.Connected, st.Interface, st.NodeIP, strings.Join(st.AdvertisedRoutes, ","), st.Detail)
				flushTabWriter(w)
				return nil
			},
		},
	)
	return cmd
}

func newNetworkCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateNetworkParams
	var rulesJSON string
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a virtual network / VPC",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			if rulesJSON != "" {
				if err := json.Unmarshal([]byte(rulesJSON), &params.FirewallRules); err != nil {
					return fmt.Errorf("parse --rules JSON: %w", err)
				}
			}
			n, err := rt.client().CreateNetwork(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(n)
			}
			fmt.Printf("Created network %s (%s, %s)\n", n.Name, n.ID, n.CIDR)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.CIDR, "cidr", "", "IPv4 CIDR block (required)")
	cmd.Flags().StringVar(&params.BridgeName, "bridge", "", "Optional bridge interface name")
	cmd.Flags().StringVar(&params.Isolation, "isolation", "vpc", "Isolation mode (none, vpc, strict, sandbox)")
	cmd.Flags().BoolVar(&params.VPNExpose, "vpn-expose", false, "Expose network CIDR via configured VPN provider")
	cmd.Flags().StringVar(&rulesJSON, "rules", "", "Firewall rules JSON array")
	_ = cmd.MarkFlagRequired("cidr")
	return cmd
}

func newNetworkPolicyCmd(rt *Runtime) *cobra.Command {
	var params client.UpdateNetworkPolicyParams
	var rulesJSON string
	cmd := &cobra.Command{
		Use:   "policy <id>",
		Short: "Update isolation, VPN exposure, and firewall rules for a network",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rulesJSON != "" {
				if err := json.Unmarshal([]byte(rulesJSON), &params.FirewallRules); err != nil {
					return fmt.Errorf("parse --rules JSON: %w", err)
				}
			}
			n, err := rt.client().UpdateNetworkPolicy(cmd.Context(), args[0], params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(n)
			}
			fmt.Printf("Updated network %s (%s, vpn=%v, rules=%d)\n", n.Name, n.Isolation, n.VPNExpose, len(n.FirewallRules))
			return nil
		},
	}
	cmd.Flags().StringVar(&params.Isolation, "isolation", "", "Isolation mode (none, vpc, strict, sandbox)")
	cmd.Flags().BoolVar(&params.VPNExpose, "vpn-expose", false, "Expose network CIDR via configured VPN provider")
	cmd.Flags().StringVar(&rulesJSON, "rules", "", "Firewall rules JSON array")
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
	var (
		clearFlag   bool
		replaceFlag bool
		unsetKeys   []string
	)
	cmd := &cobra.Command{
		Use:   "env <vm> [KEY=VALUE ...]",
		Short: "Get or set VM environment variables",
		Long: `Show, set, or remove VM environment variables.

With no KEY=VALUE arguments and no flags, prints the current environment.
KEY=VALUE arguments are merged into the existing environment: other keys are
kept. --unset removes keys. --replace makes the given KEY=VALUE pairs the whole
environment, removing every other key; --clear removes all keys. Changes take
effect on the next start.`,
		Example: `  nexus vm env myvm                      # show
  nexus vm env myvm LOG_LEVEL=debug      # set one key, keep the rest
  nexus vm env myvm --unset LOG_LEVEL    # remove one key
  nexus vm env myvm --replace A=1 B=2    # environment becomes exactly A and B`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			vmRef := args[0]
			pairs := args[1:]
			switch {
			case clearFlag && (replaceFlag || len(unsetKeys) > 0 || len(pairs) > 0):
				return fmt.Errorf("--clear takes no KEY=VALUE arguments and cannot be combined with --replace or --unset")
			case replaceFlag && len(unsetKeys) > 0:
				return fmt.Errorf("--replace and --unset cannot be combined")
			case replaceFlag && len(pairs) == 0:
				return fmt.Errorf("--replace needs at least one KEY=VALUE (use --clear to remove everything)")
			}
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
			if len(pairs) == 0 && len(unsetKeys) == 0 {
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
				printEnv(vm.Env)
				return nil
			}
			env, err := parseEnvPairs(pairs)
			if err != nil {
				return err
			}
			var vm *client.VM
			if replaceFlag {
				vm, err = rt.client().UpdateEnv(ctx, vmRef, env)
			} else {
				vm, err = rt.client().PatchEnv(ctx, vmRef, env, unsetKeys)
			}
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			printEnv(vm.Env)
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearFlag, "clear", false, "Remove all environment variables")
	cmd.Flags().BoolVar(&replaceFlag, "replace", false, "Make the given KEY=VALUE pairs the whole environment, removing all other keys")
	cmd.Flags().StringArrayVar(&unsetKeys, "unset", nil, "Remove an environment variable (repeatable)")
	return cmd
}

func parseEnvPairs(pairs []string) (map[string]string, error) {
	env := make(map[string]string, len(pairs))
	for _, arg := range pairs {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid env var %q (expected KEY=VALUE)", arg)
		}
		env[k] = v
	}
	return env, nil
}

func printEnv(env map[string]string) {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%s=%s\n", k, env[k])
	}
}

// driveOwnerColumn shows a drive's owner, or that it has none.
func driveOwnerColumn(d client.Drive) string {
	if d.Owner == "" {
		return "(none: operators only)"
	}
	return d.Owner
}
