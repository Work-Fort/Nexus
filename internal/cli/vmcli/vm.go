// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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
		newSetDeviceClassesCmd(rt),
		newVMDeleteCmd(rt),
		newVMStartCmd(rt),
		newVMStopCmd(rt),
		newVMActionCmd(rt, "pause", "Pause a running VM: freeze its processes, keeping memory and state", "Paused", rt.pauseVM),
		newVMActionCmd(rt, "resume", "Resume a paused VM (a held VM has to be released first)", "Resumed", rt.resumeVM),
		newVMHoldCmd(rt, "hold", "Hold a VM: nothing starts or resumes it until it is released", "Held", rt.holdVM),
		newVMReleaseCmd(rt),
		newVMHoldCmd(rt, "interrupt", "Interrupt a VM: hold it and pause it if it is running", "Interrupted", rt.interruptVM),
		newVMLogsCmd(rt),
		newVMHeartbeatCmd(rt),
		newVMExportCmd(rt),
		newVMImportCmd(rt),
		newVMSyncShellCmd(rt),
		newUpdateImageCmd(rt),
		newUpdateResourcesCmd(rt),
		newSharesCmd(rt),
		newEnvCmd(rt),
		newRestartPolicyCmd(rt),
		newHealthCheckCmd(rt),
		newStopGraceCmd(rt),
		newRunsAsCmd(rt),
		newExecCmd(rt),
		newVMSetOwnerCmd(rt),
		newVMSnapshotCmd(rt),
	)
	return cmd
}

func newVMSetOwnerCmd(rt *Runtime) *cobra.Command {
	var owner, expected string
	cmd := &cobra.Command{
		Use:   "set-owner <vm> --owner <new> --expected-owner <old>",
		Short: "Hand a stopped VM to another owner (operators only)",
		Long: "Reassign a stopped VM's owner in place, keeping its ID, tags, drives,\n" +
			"shares and node. --expected-owner must be the VM's current owner; pass\n" +
			"--expected-owner \"\" for a VM without one. The VM must fit the new owner's\n" +
			"quotas, and its attached drives and restricted host shares must already be\n" +
			"usable by the new owner. Only an operator may run this: a rule granting\n" +
			"\"*\" or node:admin, or the local host.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("expected-owner") {
				return fmt.Errorf("--expected-owner is required (\"\" for a VM without an owner)")
			}
			vm, err := rt.client().SetVMOwner(cmd.Context(), args[0], owner, expected)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("VM %s is owned by %s\n", vm.Name, vm.Owner)
			return nil
		},
	}
	cmd.Flags().StringVar(&owner, "owner", "", "The new owner (required)")
	cmd.Flags().StringVar(&expected, "expected-owner", "", "The VM's current owner; \"\" for none (required)")
	_ = cmd.MarkFlagRequired("owner")
	return cmd
}

func newVMListCmd(rt *Runtime) *cobra.Command {
	var tags []string
	var hardware bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List VMs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			vms, err := rt.client().ListVMs(cmd.Context(), client.ListVMsFilter{Tags: tags, Hardware: hardware})
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vms)
			}
			w := newTabWriter()
			if hardware {
				fmt.Fprintln(w, "ID\tNAME\tTAGS\tSTATE\tIP\tHARDWARE")
			} else {
				fmt.Fprintln(w, "ID\tNAME\tTAGS\tSTATE\tIP")
			}
			for _, vm := range vms {
				if hardware {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", vm.ID, vm.Name, strings.Join(vm.Tags, ","), displayState(&vm), vm.IP, hardwareSummary(vm.Hardware))
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", vm.ID, vm.Name, strings.Join(vm.Tags, ","), displayState(&vm), vm.IP)
			}
			flushTabWriter(w)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "Filter by tag (can be repeated)")
	cmd.Flags().BoolVar(&hardware, "hardware", false, "List only VMs holding hardware, with a HARDWARE column")
	return cmd
}

// hardwareSummary is the HARDWARE column: the declared classes and the count
// of explicitly attached devices, e.g. "gpu,rdma +1 dev"; "-" for none.
func hardwareSummary(hw *client.VMHardware) string {
	if hw == nil {
		return "-"
	}
	s := strings.Join(hw.DeviceClasses, ",")
	if n := len(hw.Devices); n > 0 {
		if s != "" {
			s += " "
		}
		s += fmt.Sprintf("+%d dev", n)
	}
	if s == "" {
		return "-"
	}
	return s
}

// printVMHardware writes the "Hardware:" section of a VM's details, without
// host paths.
func printVMHardware(w *tabwriter.Writer, hw *client.VMHardware) {
	if hw == nil {
		return
	}
	fmt.Fprintln(w, "Hardware:\t")
	classes := strings.Join(hw.DeviceClasses, ", ")
	if classes == "" {
		classes = "-"
	}
	fmt.Fprintf(w, "  Device classes:\t%s\n", classes)
	for _, r := range hw.Resolved {
		fmt.Fprintf(w, "  Resolved:\t%s%s\n", r.Class, sharedSuffix(r.Shared))
	}
	for _, d := range hw.Devices {
		fmt.Fprintf(w, "  Device:\t%s (%s) %s%s\n", d.Name, d.ID, d.Class, sharedSuffix(d.Shared))
	}
}

func sharedSuffix(shared bool) string {
	if shared {
		return " (shared)"
	}
	return ""
}

// parseDeviceClassArgs splits "gpu,npu" (or repeated args) into classes;
// "", "none" or "-" clear them.
func parseDeviceClassArgs(args []string) []string {
	out := []string{}
	for _, a := range args {
		for _, c := range strings.Split(a, ",") {
			c = strings.TrimSpace(c)
			if c == "" || c == "none" || c == "-" {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func newSetDeviceClassesCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "set-device-classes <vm> [gpu,npu,rdma|none]",
		Short: "Replace the hardware classes a stopped VM claims (none clears them)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := rt.longClient().SetDeviceClasses(cmd.Context(), args[0], parseDeviceClassArgs(args[1:]))
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("Device classes of VM %s: %s\n", vm.Name, hardwareSummary(vm.Hardware))
			return nil
		},
	}
}

func newVMGetCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:     "get <id>",
		Aliases: []string{"inspect"},
		Short:   "Get VM details",
		Args:    cobra.ExactArgs(1),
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
	var health healthFlags
	var idleTimeoutStr, maxDurationStr, stoppedTTLStr, stopGraceStr, memoryStr string
	var labelArgs []string
	var additionalGIDs []uint
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			labels, err := parseLabelFlags(labelArgs)
			if err != nil {
				return err
			}
			params.Labels = labels
			for _, g := range additionalGIDs {
				if g > math.MaxUint32 {
					return fmt.Errorf("invalid --additional-gid %d: out of range", g)
				}
				params.AdditionalGIDs = append(params.AdditionalGIDs, uint32(g))
			}
			if cmd.Flags().Changed("memory") {
				mib, err := parseMemoryMiB(memoryStr)
				if err != nil {
					return err
				}
				setCreateMemory(&params, mib)
			}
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
			if strings.TrimSpace(stopGraceStr) != "" {
				sec, err := parseGrace("--stop-grace", stopGraceStr)
				if err != nil {
					return err
				}
				params.StopGraceSec = sec
			}
			check, err := health.check(cmd)
			if err != nil {
				return err
			}
			params.HealthCheck = check
			vm, err := rt.longClient().CreateVM(cmd.Context(), params)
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
	cmd.Flags().StringArrayVar(&labelArgs, "label", nil, "VM label as key=value (can be repeated)")
	cmd.Flags().StringVar(&params.User, "user", "", "Numeric UID:GID the container runs as, e.g. 1000:1000 (default: the image's USER)")
	cmd.Flags().UintSliceVar(&additionalGIDs, "additional-gid", nil, "Supplementary numeric group ID (can be repeated)")
	cmd.Flags().BoolVar(&params.AllowRoot, "allow-root", false, "Allow the container to run as uid 0 (needs --allow-root-reason)")
	cmd.Flags().StringVar(&params.AllowRootReason, "allow-root-reason", "", "Why the VM must run as root (audited)")
	cmd.Flags().StringVar(&params.Image, "image", "", "OCI image")
	cmd.Flags().StringVar(&params.Runtime, "runtime", "", "Container runtime handler, e.g. io.containerd.kata.v2 (default: the daemon's)")
	cmd.Flags().StringVar(&params.NetworkID, "network", "", "Virtual network ID or name")
	cmd.Flags().StringVar(&params.RootSize, "root-size", "", "Root filesystem size limit")
	cmd.Flags().IntVar(&params.Cores, "cores", 0, "CPU core limit (cgroup quota)")
	cmd.Flags().StringVar(&memoryStr, "memory", "", "Memory limit, e.g. 768M, 1.5G or 2G (a bare number is GiB)")
	cmd.Flags().StringVar(&idleTimeoutStr, "idle-timeout", "", "Idle timeout before automatic reaping (e.g. 15m, 1h)")
	cmd.Flags().StringVar(&maxDurationStr, "max-duration", "", "Max runtime duration before automatic reaping (e.g. 2h)")
	cmd.Flags().StringVar(&stoppedTTLStr, "stopped-ttl", "", "Delete the VM this long after it stops (e.g. 10m)")
	cmd.Flags().StringVar(&params.RunsAs, "runs-as", "", "Identity that runs inside the VM; it may not stop, change or delete the VM")
	cmd.Flags().StringVar(&stopGraceStr, "stop-grace", "", "Time to exit after the stop signal before being killed (e.g. 5m; default 10s, max 1h)")
	cmd.Flags().StringVar(&params.RestartPolicy, "restart-policy", "", "Restart policy")
	cmd.Flags().IntVar(&params.RestartMaxTries, "restart-max-tries", 0, "Give up after this many restarts in a row under restart policy always (0 = never)")
	health.register(cmd, "health-")
	cmd.Flags().BoolVar(&params.Init, "init", false, "Enable init system provisioning")
	cmd.Flags().BoolVar(&params.NestedContainers, "nested-containers", false, "Let the VM run containers of its own, e.g. with Podman (needs a Kata runtime and vm:nested-containers or vm:privileged)")
	cmd.Flags().StringVar(&params.Template, "template", "", "Provisioning template name (implies --init)")
	cmd.Flags().StringArrayVar(&params.DeviceClasses, "device-class", nil, "Host hardware class the VM claims at each start: gpu, npu or rdma (repeatable; needs --memory)")
	cmd.Flags().StringSliceVar(&params.Shares, "share", nil, "Configured host share to attach: <share> or <share>/<subpath> (repeatable). A share is read-only unless the operator configured it with read_only: false; a restricted share needs the host-share:attach permission")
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
	var graceStr string
	var opts client.StopVMOptions
	cmd := &cobra.Command{
		Use:   "stop <id>",
		Short: "Stop a VM",
		Long: `Send the VM's stop signal and kill it if it has not exited within the grace
period: --grace, else the VM's own setting (see "vm stop-grace"), else 10s.

The VM then stays stopped, whatever its restart policy, also across daemon
restarts, host reboots and image updates, until it is started explicitly.

With --async the command returns once the signal was sent instead of waiting.
The VM shows as "draining" until it has exited.

Stopping a VM that is already stopping sends no second signal. --grace can then
shorten the remaining time but not extend it. A stop cannot be cancelled.

--force kills the VM at once, without its stop signal or grace period. Use it
on a VM whose guest no longer responds; it also cuts short a stop in progress.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("grace") {
				sec, err := parseGrace("--grace", graceStr)
				if err != nil {
					return err
				}
				opts.GraceSec = &sec
			}
			if err := rt.client().StopVMWithOptions(cmd.Context(), args[0], opts); err != nil {
				return err
			}
			if opts.Async {
				fmt.Println("Stopping in the background")
				return nil
			}
			fmt.Println("Stopped")
			return nil
		},
	}
	cmd.Flags().StringVar(&graceStr, "grace", "", "Time to exit before being killed, for this stop only (e.g. 30m; max 1h)")
	cmd.Flags().BoolVar(&opts.Async, "async", false, "Return once the stop signal was sent instead of waiting for the VM to stop")
	cmd.Flags().BoolVar(&opts.Force, "force", false, "Kill the VM at once, skipping its stop signal and grace period")
	cmd.MarkFlagsMutuallyExclusive("force", "grace")
	return cmd
}

// parseGrace parses a grace period flag into whole seconds. The daemon checks
// the range.
func parseGrace(flag, s string) (int, error) {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil || d < 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid %s %q: want whole seconds, e.g. 90s or 30m", flag, s)
	}
	return int(d / time.Second), nil
}

// displayState is the VM's state, or "draining" while it is being stopped.
func displayState(vm *client.VM) string {
	state := vm.State
	if vm.Draining {
		state = "draining"
	}
	if vm.Held {
		state += " (held)"
	}
	return state
}

func newStopGraceCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "stop-grace <vm> <duration>",
		Short: "Set how long a VM has to exit when stopped",
		Long:  "Set the time between the VM's stop signal and SIGKILL, up to 1h. 0s restores the default of 10s.",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			sec, err := parseGrace("duration", args[1])
			if err != nil {
				return err
			}
			vm, err := rt.client().UpdateStopGrace(cmd.Context(), args[0], sec)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			fmt.Printf("Stop grace updated: %s\n", displayGrace(vm))
			return nil
		},
	}
}

func newRunsAsCmd(rt *Runtime) *cobra.Command {
	var clearIt bool
	cmd := &cobra.Command{
		Use:   "runs-as <vm> [identity]",
		Short: "Set the identity that runs inside a VM",
		Long: `Set the identity that runs inside a VM. That identity may then not stop,
change or delete the VM, so a mistake can't leave it offline; another identity
has to. It applies at once, also to a running VM. --clear removes it. The
identity named here can't change or clear it.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearIt == (len(args) == 2) {
				return fmt.Errorf("give an identity or --clear")
			}
			var runsAs string
			if !clearIt {
				if runsAs = args[1]; runsAs == "" {
					return fmt.Errorf("identity must not be empty; use --clear to remove it")
				}
			}
			vm, err := rt.client().UpdateRunsAs(cmd.Context(), args[0], runsAs)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			if vm.RunsAs == "" {
				fmt.Printf("Runs as cleared for %s\n", vm.Name)
			} else {
				fmt.Printf("%s runs as %s\n", vm.Name, vm.RunsAs)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearIt, "clear", false, "Remove the identity")
	return cmd
}

func displayGrace(vm *client.VM) string {
	if vm.StopGraceSec == 0 {
		return "10s (default)"
	}
	return (time.Duration(vm.StopGraceSec) * time.Second).String()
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
	var allowRoot, noAllowRoot bool
	var allowRootReason string
	cmd := &cobra.Command{
		Use:   "update-image <vm> <image>",
		Short: "Update a VM's image (requires stopped VM)",
		Long: "Update a VM's image (requires stopped VM).\n\n" +
			"--allow-root with --allow-root-reason lets the new container run as root;\n" +
			"--no-allow-root clears the opt-in. Without either the VM keeps its opt-in.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var opts client.UpdateImageOptions
			switch {
			case allowRoot && noAllowRoot:
				return fmt.Errorf("--allow-root and --no-allow-root can't be used together")
			case allowRoot:
				opts.AllowRoot = &allowRoot
			case noAllowRoot:
				f := false
				opts.AllowRoot = &f
			}
			opts.AllowRootReason = allowRootReason
			vm, err := rt.longClient().UpdateImageWithOptions(cmd.Context(), args[0], args[1], opts)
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
	cmd.Flags().BoolVar(&allowRoot, "allow-root", false, "Let the VM's container run as root (needs --allow-root-reason)")
	cmd.Flags().BoolVar(&noAllowRoot, "no-allow-root", false, "Clear the VM's allow_root opt-in and its reason")
	cmd.Flags().StringVar(&allowRootReason, "allow-root-reason", "", "Why the VM must run as root (with --allow-root)")
	return cmd
}

func newSharesCmd(rt *Runtime) *cobra.Command {
	var add, remove, set []string
	cmd := &cobra.Command{
		Use:   "shares <vm>",
		Short: "Show or change a VM's host shares (changes require stopped VM)",
		Long: `Without flags, list the VM's host shares, each with rw (the VM can write to it)
or ro (read-only) and its path in the VM; ? means this node no longer configures
the share. --add and --remove change individual shares and keep the rest; --set
replaces them all. Shares that the daemon's configuration attaches to every VM
(auto_attach) always stay. Adding a restricted share needs the host-share:attach
permission. The next start uses the new mounts. The VM keeps its ID, network address, drives, devices,
environment and root filesystem.`,
		Example: `  nexus vm shares web                                   # list
  nexus vm shares web --add models --remove accounts/a  # change some, keep the rest
  nexus vm shares web --set models --set accounts/b     # exactly these
  nexus vm shares web --set ""                          # none`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var vm *client.VM
			var err error
			switch ctx := cmd.Context(); {
			case cmd.Flags().Changed("set"):
				vm, err = rt.client().UpdateShares(ctx, args[0], set)
			case cmd.Flags().Changed("add") || cmd.Flags().Changed("remove"):
				if len(add) == 0 && len(remove) == 0 {
					return fmt.Errorf("--add and --remove need the name of a share")
				}
				vm, err = rt.client().PatchShares(ctx, args[0], add, remove)
			default:
				vm, err = rt.client().GetVM(ctx, args[0])
			}
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			if len(vm.Shares) == 0 {
				fmt.Println("No host shares attached")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			for _, sh := range shareRows(vm) {
				if sh.path == "" {
					fmt.Fprintf(w, "%s\t%s\n", sh.entry, sh.mode)
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%s\n", sh.entry, sh.mode, sh.path)
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringSliceVar(&add, "add", nil, "Attach <share> or <share>/<subpath> (repeatable)")
	cmd.Flags().StringSliceVar(&remove, "remove", nil, "Detach <share> or <share>/<subpath> (repeatable)")
	cmd.Flags().StringSliceVar(&set, "set", nil, "Make the given shares the only ones (repeatable)")
	cmd.MarkFlagsMutuallyExclusive("set", "add")
	cmd.MarkFlagsMutuallyExclusive("set", "remove")
	return cmd
}

// setCreateMemory puts a memory limit in MiB into params: whole GiB as
// memory_gib, which daemons from before MiB limits also accept, the rest as
// memory_mib.
func setCreateMemory(params *client.CreateVMParams, mib int) {
	params.MemoryMiB, params.MemoryGiB = 0, 0
	if mib%mibPerGiB == 0 {
		params.MemoryGiB = mib / mibPerGiB
	} else {
		params.MemoryMiB = mib
	}
}

func newUpdateResourcesCmd(rt *Runtime) *cobra.Command {
	var cores int
	var memoryStr string
	cmd := &cobra.Command{
		Use:   "update-resources <vm>",
		Short: "Change a VM's CPU cores and memory (requires stopped VM)",
		Long: `Give --cores, --memory or both; what is left out stays as it is, and 0 removes
the limit. The next start applies the new values. The VM keeps its ID, network
address, drives, devices, environment and root filesystem.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var newCores, newMemoryMiB *int
			if cmd.Flags().Changed("cores") {
				newCores = &cores
			}
			if cmd.Flags().Changed("memory") {
				mib, err := parseMemoryMiB(memoryStr)
				if err != nil {
					return err
				}
				newMemoryMiB = &mib
			}
			if newCores == nil && newMemoryMiB == nil {
				return fmt.Errorf("give --cores, --memory or both")
			}
			vm, err := rt.client().UpdateResourcesMiB(cmd.Context(), args[0], newCores, newMemoryMiB)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			limit := func(n int, unit string) string {
				if n == 0 {
					return "no limit"
				}
				return strconv.Itoa(n) + unit
			}
			fmt.Printf("Resources updated: cores %s, memory %s\n", limit(vm.Cores, ""), formatMemoryMiB(vm.MemoryLimitMiB()))
			return nil
		},
	}
	cmd.Flags().IntVar(&cores, "cores", 0, "CPU core limit (0 = no limit)")
	cmd.Flags().StringVar(&memoryStr, "memory", "", "Memory limit, e.g. 768M, 1.5G or 2G; a bare number is GiB (0 = no limit); also --memory-gib")
	// "vm create" calls it --memory, the API memory_mib or memory_gib.
	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "memory-gib" {
			name = "memory"
		}
		return pflag.NormalizedName(name)
	})
	return cmd
}

func newRestartPolicyCmd(rt *Runtime) *cobra.Command {
	var maxTries int
	cmd := &cobra.Command{
		Use:   "restart-policy <vm> <policy> <strategy>",
		Short: "Update VM restart policy",
		Long: `Policy: none, on-boot, always. Strategy: immediate, backoff, fixed.

With --max-tries, policy always gives up after that many tries in a row to
restart the VM. A VM that stays up for 10 minutes starts over, as does one that
is started explicitly. 0 removes the limit. Without the flag it is unchanged.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			var limit *int
			if cmd.Flags().Changed("max-tries") {
				limit = &maxTries
			}
			vm, err := rt.client().UpdateRestartPolicyWithLimit(cmd.Context(), args[0], args[1], args[2], limit)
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
	cmd.Flags().IntVar(&maxTries, "max-tries", 0, "Give up after this many tries in a row (0 = never)")
	return cmd
}

// shareRow is one attached host share as the CLI shows it.
type shareRow struct {
	entry string
	mode  string // rw, ro, or ? when the daemon didn't say
	path  string // path in the container; empty when unknown
}

// shareRows lists vm's host shares in order with rw or ro from its
// share_mounts. An entry without a mount (an older daemon, or a share this
// node no longer configures) shows "?".
func shareRows(vm *client.VM) []shareRow {
	mounts := make(map[string]client.ShareMount, len(vm.ShareMounts))
	for _, m := range vm.ShareMounts {
		mounts[m.Entry] = m
	}
	rows := make([]shareRow, 0, len(vm.Shares))
	for _, entry := range vm.Shares {
		row := shareRow{entry: entry, mode: "?"}
		if m, ok := mounts[entry]; ok {
			row.mode, row.path = "ro", m.ContainerPath
			if m.Writable {
				row.mode = "rw"
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func printVMDetail(w *tabwriter.Writer, vm *client.VM) {
	fmt.Fprintf(w, "ID:\t%s\n", vm.ID)
	fmt.Fprintf(w, "Name:\t%s\n", vm.Name)
	fmt.Fprintf(w, "Tags:\t%s\n", strings.Join(vm.Tags, ", "))
	if len(vm.Labels) > 0 {
		keys := make([]string, 0, len(vm.Labels))
		for k := range vm.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+vm.Labels[k])
		}
		fmt.Fprintf(w, "Labels:\t%s\n", strings.Join(pairs, ", "))
	}
	if vm.User != "" {
		fmt.Fprintf(w, "User:\t%s\n", vm.User)
	}
	if len(vm.AdditionalGIDs) > 0 {
		gids := make([]string, len(vm.AdditionalGIDs))
		for i, g := range vm.AdditionalGIDs {
			gids[i] = strconv.FormatUint(uint64(g), 10)
		}
		fmt.Fprintf(w, "Additional GIDs:\t%s\n", strings.Join(gids, ", "))
	}
	if vm.AllowRoot {
		fmt.Fprintf(w, "Allow Root:\t%s\n", vm.AllowRootReason)
	}
	fmt.Fprintf(w, "State:\t%s\n", displayState(vm))
	if vm.DrainDeadline != nil {
		fmt.Fprintf(w, "Drain Deadline:\t%s\n", *vm.DrainDeadline)
	}
	if vm.StopHold {
		fmt.Fprintf(w, "Stop Hold:\ttrue\n")
	}
	if vm.Held {
		fmt.Fprintf(w, "Held:\ttrue (generation %d)\n", vm.HoldGeneration)
		if vm.HoldReason != "" {
			fmt.Fprintf(w, "Hold reason:\t%s\n", vm.HoldReason)
		}
		if vm.HoldID != "" {
			fmt.Fprintf(w, "Hold id:\t%s\n", vm.HoldID)
		}
		if vm.HeldBy != "" {
			fmt.Fprintf(w, "Held by:\t%s\n", vm.HeldBy)
		}
	}
	fmt.Fprintf(w, "Image:\t%s\n", vm.Image)
	if rows := shareRows(vm); len(rows) > 0 {
		parts := make([]string, len(rows))
		for i, sh := range rows {
			parts[i] = sh.entry + " (" + sh.mode
			if sh.path != "" {
				parts[i] += " at " + sh.path
			}
			parts[i] += ")"
		}
		fmt.Fprintf(w, "Shares:\t%s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(w, "Runtime:\t%s\n", vm.Runtime)
	if vm.NestedContainers {
		fmt.Fprintf(w, "Nested Containers:\tyes\n")
	}
	fmt.Fprintf(w, "IP:\t%s\n", vm.IP)
	if vm.RootSize != nil {
		fmt.Fprintf(w, "Root Size:\t%s\n", *vm.RootSize)
	}
	fmt.Fprintf(w, "Restart Policy:\t%s\n", vm.RestartPolicy)
	if vm.RestartMaxTries > 0 {
		tries := fmt.Sprintf("%d of %d", vm.RestartTries, vm.RestartMaxTries)
		if vm.RestartGaveUp {
			tries += " (gave up)"
		}
		fmt.Fprintf(w, "Restart Tries:\t%s\n", tries)
	}
	printHealth(w, vm)
	fmt.Fprintf(w, "Stop Grace:\t%s\n", displayGrace(vm))
	if vm.RunsAs != "" {
		fmt.Fprintf(w, "Runs As:\t%s\n", vm.RunsAs)
	}
	if vm.StoppedTTLSec > 0 {
		fmt.Fprintf(w, "Stopped TTL:\t%s\n", time.Duration(vm.StoppedTTLSec)*time.Second)
	}
	if vm.ExitReason != "" {
		exit := vm.ExitReason
		if vm.LastExitCode != nil {
			exit = fmt.Sprintf("%s (code %d)", exit, *vm.LastExitCode)
		}
		fmt.Fprintf(w, "Last Exit:\t%s\n", exit)
		if vm.ExitDetail != "" {
			fmt.Fprintf(w, "Exit Detail:\t%s\n", vm.ExitDetail)
		}
	}
	printVMHardware(w, vm.Hardware)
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

func (rt *Runtime) pauseVM(ctx context.Context, ref string) (*client.VM, error) {
	return rt.client().PauseVM(ctx, ref)
}

func (rt *Runtime) resumeVM(ctx context.Context, ref string) (*client.VM, error) {
	return rt.client().ResumeVM(ctx, ref)
}

func (rt *Runtime) holdVM(ctx context.Context, ref string, o client.HoldOptions) (*client.VM, error) {
	return rt.client().HoldVM(ctx, ref, o)
}

func (rt *Runtime) interruptVM(ctx context.Context, ref string, o client.HoldOptions) (*client.VM, error) {
	return rt.client().InterruptVM(ctx, ref, o)
}

func newVMHoldCmd(rt *Runtime, use, short, done string, fn func(context.Context, string, client.HoldOptions) (*client.VM, error)) *cobra.Command {
	var o client.HoldOptions
	cmd := &cobra.Command{
		Use:   use + " <id>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := fn(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			fmt.Printf("%s: %s is %s, held at generation %d\n", done, vm.Name, vm.State, vm.HoldGeneration)
			return nil
		},
	}
	cmd.Flags().StringVar(&o.HoldID, "hold-id", "", "Opaque id of the hold, kept and shown with it")
	cmd.Flags().StringVar(&o.Reason, "reason", "", "Why the VM is held")
	return cmd
}

func newVMReleaseCmd(rt *Runtime) *cobra.Command {
	var o client.ReleaseOptions
	cmd := &cobra.Command{
		Use:   "release <id>",
		Short: "Release a VM's hold; an interrupted (paused) VM is stopped unless --resume",
		Long: "Release a VM's hold. --generation must be the VM's current hold generation (see vm get), " +
			"unless --force. A paused VM is stopped first, so its next start is a fresh launch; --resume " +
			"thaws it instead, continuing the exact command that was interrupted.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("generation") && !o.Force {
				return fmt.Errorf("name the hold with --generation N (see vm get), or use --force")
			}
			vm, err := rt.client().ReleaseVM(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			fmt.Printf("Released: %s is %s\n", vm.Name, vm.State)
			return nil
		},
	}
	cmd.Flags().Int64Var(&o.Generation, "generation", 0, "The VM's current hold generation")
	cmd.Flags().BoolVar(&o.Force, "force", false, "Release whatever the generation (logged)")
	cmd.Flags().BoolVar(&o.Resume, "resume", false, "Thaw a paused VM, continuing the interrupted command, instead of stopping it")
	return cmd
}

func newVMActionCmd(rt *Runtime, use, short, done string, fn func(context.Context, string) (*client.VM, error)) *cobra.Command {
	return &cobra.Command{
		Use:   use + " <id>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vm, err := fn(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			held := ""
			if vm.Held {
				held = ", held"
			}
			fmt.Printf("%s: %s is %s%s\n", done, vm.Name, vm.State, held)
			return nil
		},
	}
}

// parseLabelFlags reads repeated --label key=value flags; the daemon checks
// the keys and values.
func parseLabelFlags(args []string) (map[string]string, error) {
	if len(args) == 0 {
		return nil, nil
	}
	labels := make(map[string]string, len(args))
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --label %q: want key=value", a)
		}
		labels[k] = v
	}
	return labels, nil
}
