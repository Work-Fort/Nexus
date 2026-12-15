// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

func newVMCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vm",
		Short: "Manage VMs",
	}
	cmd.AddCommand(
		newVMListCmd(rt),
		newVMGetCmd(rt),
		newVMCreateCmd(rt),
		newVMDeleteCmd(rt),
		newVMStartCmd(rt),
		newVMStopCmd(rt),
		newVMLogsCmd(rt),
		newVMHeartbeatCmd(rt),
		newVMExportCmd(rt),
		newVMImportCmd(rt),
		newVMSyncShellCmd(rt),
		newUpdateImageCmd(rt),
		newEnvCmd(rt),
		newRestartPolicyCmd(rt),
		newExecCmd(rt),
	)
	return cmd
}

func newVMListCmd(rt *Runtime) *cobra.Command {
	var tags []string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List VMs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			vms, err := rt.client().ListVMs(cmd.Context(), client.ListVMsFilter{Tags: tags})
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vms)
			}
			w := newTabWriter()
			fmt.Fprintln(w, "ID\tNAME\tTAGS\tSTATE\tIP")
			for _, vm := range vms {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", vm.ID, vm.Name, strings.Join(vm.Tags, ","), vm.State, vm.IP)
			}
			flushTabWriter(w)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "Filter by tag (can be repeated)")
	return cmd
}

func newVMGetCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Get VM details",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := rt.client().GetVM(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			w := newTabWriter()
			printVMDetail(w, vm)
			flushTabWriter(w)
			return nil
		},
	}
}

func newVMCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateVMParams
	var idleTimeoutStr, maxDurationStr, stoppedTTLStr string
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			if strings.TrimSpace(idleTimeoutStr) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(idleTimeoutStr))
				if err != nil {
					return fmt.Errorf("invalid --idle-timeout %q: %w", idleTimeoutStr, err)
				}
				params.IdleTimeoutSec = int(d / time.Second)
			}
			if strings.TrimSpace(maxDurationStr) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(maxDurationStr))
				if err != nil {
					return fmt.Errorf("invalid --max-duration %q: %w", maxDurationStr, err)
				}
				params.MaxDurationSec = int(d / time.Second)
			}
			if strings.TrimSpace(stoppedTTLStr) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(stoppedTTLStr))
				if err != nil || d < 0 {
					return fmt.Errorf("invalid --stopped-ttl %q", stoppedTTLStr)
				}
				params.StoppedTTLSec = int(d / time.Second)
			}
			vm, err := rt.client().CreateVM(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("Created VM %s (%s)\n", vm.Name, vm.ID)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&params.Tags, "tag", nil, "VM tag (can be repeated)")
	cmd.Flags().StringVar(&params.Image, "image", "", "OCI image")
	cmd.Flags().StringVar(&params.NetworkID, "network", "", "Virtual network ID or name")
	cmd.Flags().StringVar(&params.RootSize, "root-size", "", "Root filesystem size limit")
	cmd.Flags().IntVar(&params.Cores, "cores", 0, "CPU core limit (cgroup quota)")
	cmd.Flags().IntVar(&params.MemoryGiB, "memory", 0, "Memory limit in GiB")
	cmd.Flags().StringVar(&idleTimeoutStr, "idle-timeout", "", "Idle timeout before automatic reaping (e.g. 15m, 1h)")
	cmd.Flags().StringVar(&maxDurationStr, "max-duration", "", "Max runtime duration before automatic reaping (e.g. 2h)")
	cmd.Flags().StringVar(&stoppedTTLStr, "stopped-ttl", "", "Delete the VM this long after it stops (e.g. 10m)")
	cmd.Flags().StringVar(&params.RestartPolicy, "restart-policy", "", "Restart policy")
	cmd.Flags().BoolVar(&params.Init, "init", false, "Enable init system provisioning")
	cmd.Flags().StringVar(&params.Template, "template", "", "Provisioning template name (implies --init)")
	cmd.Flags().StringSliceVar(&params.Shares, "share", nil, "Allowlisted read-only host share names to attach")
	return cmd
}

func newVMDeleteCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().DeleteVM(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Println("Deleted")
			return nil
		},
	}
}

func newVMStartCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "start <id>",
		Short: "Start a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().StartVM(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Println("Started")
			return nil
		},
	}
}

func newVMStopCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "stop <id>",
		Short: "Stop a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().StopVM(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Println("Stopped")
			return nil
		},
	}
}

func newVMSyncShellCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "sync-shell <id>",
		Short: "Detect and sync VM shell",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := rt.client().SyncShell(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			fmt.Printf("Shell: %s\n", vm.Shell)
			return nil
		},
	}
}

func newUpdateImageCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "update-image <vm> <image>",
		Short: "Update a VM's image (requires stopped VM)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := rt.client().UpdateImage(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("Image updated to %s\n", vm.Image)
			return nil
		},
	}
}

func newRestartPolicyCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "restart-policy <vm> <policy> <strategy>",
		Short: "Update VM restart policy",
		Long:  "Policy: none, on-boot, always. Strategy: immediate, backoff, fixed.",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := rt.client().UpdateRestartPolicy(cmd.Context(), args[0], args[1], args[2])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("Restart policy updated: %s (%s)\n", vm.RestartPolicy, vm.RestartStrategy)
			return nil
		},
	}
}

func printVMDetail(w *tabwriter.Writer, vm *client.VM) {
	fmt.Fprintf(w, "ID:\t%s\n", vm.ID)
	fmt.Fprintf(w, "Name:\t%s\n", vm.Name)
	fmt.Fprintf(w, "Tags:\t%s\n", strings.Join(vm.Tags, ", "))
	fmt.Fprintf(w, "State:\t%s\n", vm.State)
	fmt.Fprintf(w, "Image:\t%s\n", vm.Image)
	fmt.Fprintf(w, "IP:\t%s\n", vm.IP)
	if vm.RootSize != nil {
		fmt.Fprintf(w, "Root Size:\t%s\n", *vm.RootSize)
	}
	fmt.Fprintf(w, "Restart Policy:\t%s\n", vm.RestartPolicy)
	if vm.StoppedTTLSec > 0 {
		fmt.Fprintf(w, "Stopped TTL:\t%s\n", time.Duration(vm.StoppedTTLSec)*time.Second)
	}
	if vm.ExitReason != "" {
		exit := vm.ExitReason
		if vm.LastExitCode != nil {
			exit = fmt.Sprintf("%s (code %d)", exit, *vm.LastExitCode)
		}
		fmt.Fprintf(w, "Last Exit:\t%s\n", exit)
	}
	fmt.Fprintf(w, "Created:\t%s\n", vm.CreatedAt)
}

func newVMLogsCmd(rt *Runtime) *cobra.Command {
	var opts client.VMLogsOptions
	cmd := &cobra.Command{
		Use:   "logs <vm>",
		Short: "Show a VM's main-process output",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.OnNotCaptured = func(reason string) {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: output is not being captured: %s\n", reason)
			}
			return rt.client().VMLogs(cmd.Context(), args[0], opts, cmd.OutOrStdout())
		},
	}
	cmd.Flags().IntVarP(&opts.Tail, "tail", "n", 200, "Number of lines of existing output to show")
	cmd.Flags().BoolVarP(&opts.Follow, "follow", "f", false, "Keep streaming new output until the VM stops")
	return cmd
}

func newVMHeartbeatCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "heartbeat <vm>",
		Short: "Reset a running VM's idle timer",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hb, err := rt.client().HeartbeatVM(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(hb)
			}
			fmt.Printf("Last activity: %s\n", hb.LastActivity)
			return nil
		},
	}
}
