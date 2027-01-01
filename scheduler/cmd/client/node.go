// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func parseTaintArg(raw string) (domain.Taint, error) {
	mainPart, effectPart, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok {
		return domain.Taint{}, fmt.Errorf("invalid taint %q: expected key[=value]:Effect", raw)
	}
	eff := domain.TaintEffect(strings.TrimSpace(effectPart))
	switch eff {
	case domain.EffectNoSchedule, domain.EffectPreferNoSchedule, domain.EffectNoExecute:
	default:
		return domain.Taint{}, fmt.Errorf("invalid taint effect %q: expected NoSchedule, PreferNoSchedule or NoExecute", effectPart)
	}
	key, val, _ := strings.Cut(mainPart, "=")
	key = strings.TrimSpace(key)
	if key == "" {
		return domain.Taint{}, fmt.Errorf("invalid taint %q: key is required", raw)
	}
	return domain.Taint{Key: key, Value: strings.TrimSpace(val), Effect: eff}, nil
}

func writeJSONOrLine(cmd *cobra.Command, raw []byte, asJSON bool, formatFn func() string) error {
	out := cmd.OutOrStdout()
	if asJSON {
		_, err := fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		return err
	}
	_, err := fmt.Fprintln(out, formatFn())
	return err
}

// hardwareClaimRow is one entry of GET /v1/node/status hardware_claims.
type hardwareClaimRow struct {
	VM         string   `json:"vm"`
	Persistent bool     `json:"persistent"`
	Classes    []string `json:"classes"`
	MemoryMiB  int64    `json:"memory_mib"`
}

// formatHardwareClaims renders the node's hardware claims as a table below
// the status line; empty when no hardware VM runs.
func formatHardwareClaims(rows []hardwareClaimRow) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "\nHARDWARE CLAIMS\nVM\tPERSISTENT\tCLASSES\tMEMORY")
	for _, r := range rows {
		classes := strings.Join(r.Classes, ",")
		if classes == "" {
			classes = "-"
		}
		fmt.Fprintf(w, "%s\t%t\t%s\t%d MiB\n", r.VM, r.Persistent, classes, r.MemoryMiB)
	}
	w.Flush() //nolint:errcheck // a strings.Builder never fails
	return strings.TrimRight(b.String(), "\n")
}

func nodeCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{
		Use:   "node",
		Short: "Inspect and manage node governance, consensus, memory lending, taints, and draining",
	}

	var statusJSON bool
	status := &cobra.Command{
		Use:   "status",
		Short: "Show node governance, consensus, memory lending, and RDMA status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/node/status", nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, statusJSON, func() string {
				var snap struct {
					Name     string `json:"name"`
					Schedule struct {
						Cordoned  bool           `json:"cordoned"`
						Ephemeral bool           `json:"ephemeral"`
						Taints    []domain.Taint `json:"taints"`
					} `json:"schedule"`
					Consensus struct {
						Enabled  bool   `json:"enabled"`
						Leader   bool   `json:"leader"`
						LeaderID string `json:"leader_id"`
						Term     uint64 `json:"term"`
					} `json:"consensus"`
					Link *struct {
						Enabled        bool   `json:"enabled"`
						Mode           string `json:"mode"`
						ForcedFallback bool   `json:"forced_fallback"`
					} `json:"link"`
					Lend *struct {
						Mode                   string `json:"mode"`
						BorrowedPreemptibleGiB int    `json:"borrowed_preemptible_gib"`
					} `json:"lend"`
					HardwareClaims  []hardwareClaimRow `json:"hardware_claims"`
					StorageWarnings []string           `json:"storage_warnings"`
				}
				if err := json.Unmarshal(b, &snap); err != nil {
					return strings.TrimSpace(string(b))
				}
				line := fmt.Sprintf("node %s: cordoned=%t ephemeral=%t taints=%d", snap.Name, snap.Schedule.Cordoned, snap.Schedule.Ephemeral, len(snap.Schedule.Taints))
				if snap.Consensus.Enabled {
					line += fmt.Sprintf(" raft_term=%d leader=%t (%s)", snap.Consensus.Term, snap.Consensus.Leader, snap.Consensus.LeaderID)
				}
				if snap.Link != nil && (snap.Link.Enabled || snap.Link.ForcedFallback) {
					line += fmt.Sprintf(" link=%s", snap.Link.Mode)
				}
				if snap.Lend != nil {
					line += fmt.Sprintf(" memory=%s borrowed=%dGiB", snap.Lend.Mode, snap.Lend.BorrowedPreemptibleGiB)
				}
				for _, w := range snap.StorageWarnings {
					line += "\nstorage warning: " + w
				}
				return line + formatHardwareClaims(snap.HardwareClaims)
			})
		},
	}
	status.Flags().BoolVar(&statusJSON, "json", false, "print the answer as JSON")

	var lendJSON bool
	lend := &cobra.Command{
		Use:   "lend",
		Short: "Lend part of the desktop memory reserve to preemptible jobs",
		Long: `Lend part of this workstation's desktop memory reserve to preemptible jobs.

The desktop's idle memory is pushed out (cgroup memory.reclaim) and the Nexus slice's
memory cap grows by interactive.lend_memory_gib (default: half the desktop reserve).
Only preemptible jobs may use the lent memory; "nexus node reclaim" cancels them and
restores the reserve.

This does not change whether the node takes ordinary jobs. To keep jobs off the node,
use "nexus node cordon".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/lend", []byte("{}"))
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, lendJSON, func() string {
				var st struct {
					Mode                   string `json:"mode"`
					BorrowedPreemptibleGiB int    `json:"borrowed_preemptible_gib"`
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("lend: memory=%s borrowed_preemptible=%d GiB", st.Mode, st.BorrowedPreemptibleGiB)
			})
		},
	}
	lend.Flags().BoolVar(&lendJSON, "json", false, "print the answer as JSON")

	var reclaimJSON bool
	reclaim := &cobra.Command{
		Use:   "reclaim",
		Short: "Cancel the preemptible jobs using lent memory and restore the desktop reserve",
		Long: `Reclaim the desktop memory reserve lent with "nexus node lend".

The preemptible jobs running on lent memory are cancelled and the Nexus slice's memory
cap returns to the size it has with the full desktop reserve. Ordinary jobs keep running.

This does not change whether the node takes ordinary jobs. To keep jobs off the node,
use "nexus node cordon".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/reclaim", []byte("{}"))
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, reclaimJSON, func() string {
				var st struct {
					Mode          string   `json:"mode"`
					EvictedJobIDs []string `json:"evicted_job_ids"`
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("reclaim: memory=%s evicted=%d", st.Mode, len(st.EvictedJobIDs))
			})
		},
	}
	reclaim.Flags().BoolVar(&reclaimJSON, "json", false, "print the answer as JSON")

	var taintJSON bool
	taint := &cobra.Command{
		Use:   "taint [KEY[=VALUE]:EFFECT ...]",
		Short: "Replace node taints (empty clears non-ephemeral taints)",
		RunE: func(cmd *cobra.Command, args []string) error {
			taints := make([]domain.Taint, 0, len(args))
			for _, arg := range args {
				t, err := parseTaintArg(arg)
				if err != nil {
					return err
				}
				taints = append(taints, t)
			}
			payload, _ := json.Marshal(map[string]any{"taints": taints})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/taints", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, taintJSON, func() string {
				return fmt.Sprintf("taints updated (%d configured)", len(taints))
			})
		},
	}
	taint.Flags().BoolVar(&taintJSON, "json", false, "print the answer as JSON")

	cordonVerb := func(use, short string, cordoned bool) *cobra.Command {
		var asJSON bool
		cmd := &cobra.Command{
			Use:   use,
			Short: short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				payload, _ := json.Marshal(map[string]bool{"cordoned": cordoned})
				b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/cordon", payload)
				if err != nil {
					return err
				}
				return writeJSONOrLine(cmd, b, asJSON, func() string {
					if cordoned {
						return "node cordoned"
					}
					return "node uncordoned"
				})
			},
		}
		cmd.Flags().BoolVar(&asJSON, "json", false, "print the answer as JSON")
		return cmd
	}

	var drainTarget, drainPreferred string
	var drainExecute, drainJSON bool
	drain := &cobra.Command{
		Use:   "drain",
		Short: "Cordon node and plan eviction/graceful drain of active jobs (use --evict to migrate containers immediately)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, _ := json.Marshal(map[string]any{
				"target_node":      drainTarget,
				"preferred_target": drainPreferred,
				"execute":          drainExecute,
			})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/drain", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, drainJSON, func() string {
				var plan struct {
					Node           string   `json:"node"`
					Cordoned       bool     `json:"cordoned"`
					EvictImmediate []string `json:"evict_immediate"`
					WaitGraceful   []string `json:"wait_graceful"`
					MigratedVMs    []any    `json:"migrated_vms"`
				}
				if err := json.Unmarshal(b, &plan); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("drain %s: cordoned=%t evict_immediate=%v wait_graceful=%v migrated_vms=%d", plan.Node, plan.Cordoned, plan.EvictImmediate, plan.WaitGraceful, len(plan.MigratedVMs))
			})
		},
	}
	drain.Flags().StringVar(&drainTarget, "target", "", "node name to drain (defaults to local node)")
	drain.Flags().StringVar(&drainPreferred, "to", "", "preferred destination peer name when --evict is set")
	drain.Flags().BoolVar(&drainExecute, "evict", false, "immediately evict and migrate running containers and preemptible jobs")
	drain.Flags().BoolVar(&drainJSON, "json", false, "print the answer as JSON")

	var evacTo string
	var evacPreferPerm, evacJSON bool
	evacuate := &cobra.Command{
		Use:   "evacuate",
		Short: "Cordon node and migrate running containers and preemptible jobs onto eligible peers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, _ := json.Marshal(map[string]any{
				"preferred_target": evacTo,
				"prefer_permanent": evacPreferPerm,
			})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/evacuate", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, evacJSON, func() string {
				var res struct {
					Node        string   `json:"node"`
					Cordoned    bool     `json:"cordoned"`
					MigratedVMs []any    `json:"migrated_vms"`
					EvictedJobs []string `json:"evicted_jobs"`
				}
				if err := json.Unmarshal(b, &res); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("evacuated %s: cordoned=%t migrated_vms=%d evicted_jobs=%d", res.Node, res.Cordoned, len(res.MigratedVMs), len(res.EvictedJobs))
			})
		},
	}
	evacuate.Flags().StringVar(&evacTo, "to", "", "preferred destination peer name")
	evacuate.Flags().BoolVar(&evacPreferPerm, "prefer-permanent", false, "prefer permanent nodes over ephemeral nodes")
	evacuate.Flags().BoolVar(&evacJSON, "json", false, "print the answer as JSON")

	var linkJSON bool
	linkCmd := &cobra.Command{
		Use:   "link <auto|primary|fallback>",
		Short: "Switch cluster peer link routing between automatic carrier failover, primary, or fallback VPN URLs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, _ := json.Marshal(map[string]string{"mode": args[0]})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/link-mode", payload)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, linkJSON, func() string {
				var st struct {
					Mode           string `json:"mode"`
					ForcedFallback bool   `json:"forced_fallback"`
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("link mode: %s (forced_fallback=%t)", st.Mode, st.ForcedFallback)
			})
		},
	}
	linkCmd.Flags().BoolVar(&linkJSON, "json", false, "print the answer as JSON")

	var logsSource, logsPriority, logsUnit string
	var logsLines int
	var logsJSON bool
	logsCmd := &cobra.Command{
		Use:   "logs",
		Short: "Fetch recent daemon service and kernel warning logs from the node without SSH",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			q := url.Values{}
			if logsSource != "" {
				q.Set("source", logsSource)
			}
			if logsPriority != "" {
				q.Set("priority", logsPriority)
			}
			if logsUnit != "" {
				q.Set("unit", logsUnit)
			}
			if logsLines > 0 {
				q.Set("lines", strconv.Itoa(logsLines))
			}
			path := "/v1/node/logs"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			b, err := c().Do(cmd.Context(), http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, logsJSON, func() string {
				var res struct {
					Node     string   `json:"node"`
					Unit     string   `json:"unit"`
					Daemon   []string `json:"daemon"`
					Kernel   []string `json:"kernel"`
					Warnings []string `json:"warnings"`
				}
				if err := json.Unmarshal(b, &res); err != nil {
					return strings.TrimSpace(string(b))
				}
				var sb strings.Builder
				if len(res.Daemon) > 0 {
					fmt.Fprintf(&sb, "=== %s daemon (%s) ===\n%s\n", res.Node, res.Unit, strings.Join(res.Daemon, "\n"))
				}
				if len(res.Kernel) > 0 {
					fmt.Fprintf(&sb, "=== %s kernel ===\n%s\n", res.Node, strings.Join(res.Kernel, "\n"))
				}
				if len(res.Warnings) > 0 {
					fmt.Fprintf(&sb, "=== warnings ===\n%s", strings.Join(res.Warnings, "\n"))
				}
				return strings.TrimSpace(sb.String())
			})
		},
	}
	logsCmd.Flags().StringVar(&logsSource, "source", "all", "log source: daemon, kernel, or all")
	logsCmd.Flags().IntVar(&logsLines, "lines", 100, "maximum log lines per source (1-2000)")
	logsCmd.Flags().StringVar(&logsPriority, "priority", "warning", "minimum kernel log priority (warning, err, crit, notice, info, debug)")
	logsCmd.Flags().StringVar(&logsUnit, "unit", "", "systemd unit override (default: nexus.service)")
	logsCmd.Flags().BoolVar(&logsJSON, "json", false, "print the answer as JSON")

	var telemJSON bool
	telemCmd := &cobra.Command{
		Use:   "telemetry",
		Short: "Inspect host RAM, swap, load average, uptime, and tmpfs/disk usage without SSH",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/node/telemetry", nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, telemJSON, func() string {
				var t struct {
					Node    string     `json:"node"`
					LoadAvg [3]float64 `json:"load_avg"`
					Memory  struct {
						TotalGiB     float64 `json:"total_gib"`
						AvailableGiB float64 `json:"available_gib"`
						UsedGiB      float64 `json:"used_gib"`
					} `json:"memory"`
					Filesystems []struct {
						Name     string  `json:"name"`
						Path     string  `json:"path"`
						FSType   string  `json:"fstype"`
						TotalGiB float64 `json:"total_gib"`
						AvailGiB float64 `json:"avail_gib"`
						UsedPct  float64 `json:"used_pct"`
					} `json:"filesystems"`
				}
				if err := json.Unmarshal(b, &t); err != nil {
					return strings.TrimSpace(string(b))
				}
				var sb strings.Builder
				fmt.Fprintf(&sb, "node %s: mem %.1f/%.1f GiB (avail %.1f GiB) load=%.2f %.2f %.2f",
					t.Node, t.Memory.UsedGiB, t.Memory.TotalGiB, t.Memory.AvailableGiB, t.LoadAvg[0], t.LoadAvg[1], t.LoadAvg[2])
				for _, fs := range t.Filesystems {
					fmt.Fprintf(&sb, "\n  %-14s %-7s %.1f GiB free / %.1f GiB (%.1f%% used)  %s",
						fs.Name, fs.FSType, fs.AvailGiB, fs.TotalGiB, fs.UsedPct, fs.Path)
				}
				return sb.String()
			})
		},
	}
	telemCmd.Flags().BoolVar(&telemJSON, "json", false, "print the answer as JSON")

	root.AddCommand(status, lend, reclaim, taint,
		nodeMemberCmd(c),
		cordonVerb("cordon", "Mark node unschedulable for new workloads", true),
		cordonVerb("uncordon", "Mark node schedulable again", false),
		drain,
		evacuate,
		linkCmd,
		logsCmd,
		telemCmd,
		reconcileCmd(c),
	)
	return root
}

func reconcileCmd(c func() *api.Client) *cobra.Command {
	var dryRun, asJSON bool
	cmd := &cobra.Command{
		Use:   "reconcile",
		Short: "Compare this node's VMs with cluster ownership; clean up only what the cluster explains",
		Long: "Compares the node's VMs, drives and ownership holds with the cluster's records.\n" +
			"It deletes only what the cluster explains (a VM moved away by a committed move, an incoming copy\n" +
			"of an aborted move) and reports, never deletes, anything it cannot explain. The node also runs\n" +
			"it at start and whenever it reconnects to the cluster.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := "/v1/node/reconcile"
			if dryRun {
				path += "?dry_run=true"
			}
			b, err := c().Do(cmd.Context(), http.MethodPost, path, nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, asJSON, func() string { return formatReconcile(b) })
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report what would be done without changing anything")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the answer as JSON")
	return cmd
}

type reconcileItem struct {
	VMID   string `json:"vm_id"`
	Name   string `json:"name"`
	Action string `json:"action"`
	Reason string `json:"reason"`
}

func formatReconcile(b []byte) string {
	var rep struct {
		DryRun      bool            `json:"dry_run"`
		Done        []reconcileItem `json:"done"`
		Unexplained []reconcileItem `json:"unexplained"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return strings.TrimSpace(string(b))
	}
	var sb strings.Builder
	verb := "done"
	if rep.DryRun {
		verb = "would do (dry run)"
	}
	if len(rep.Done) == 0 && len(rep.Unexplained) == 0 {
		return "nothing to reconcile"
	}
	if len(rep.Done) > 0 {
		fmt.Fprintf(&sb, "%s:\n", verb)
		for _, it := range rep.Done {
			fmt.Fprintf(&sb, "  %s %s: %s (%s)\n", it.VMID, it.Name, it.Action, it.Reason)
		}
	}
	if len(rep.Unexplained) > 0 {
		sb.WriteString("needs the operator:\n")
		for _, it := range rep.Unexplained {
			fmt.Fprintf(&sb, "  %s %s: %s (action: %s)\n", it.VMID, it.Name, it.Reason, it.Action)
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}
