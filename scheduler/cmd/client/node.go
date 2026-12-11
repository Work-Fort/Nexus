// SPDX-License-Identifier: Apache-2.0
package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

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

func nodeCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{
		Use:   "node",
		Short: "Inspect and manage node governance, consensus, away mode, taints, and draining",
	}

	var statusJSON bool
	status := &cobra.Command{
		Use:   "status",
		Short: "Show node governance, consensus, away mode, and RDMA status",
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
					Away *struct {
						Mode                   string `json:"mode"`
						BorrowedPreemptibleGiB int    `json:"borrowed_preemptible_gib"`
					} `json:"away"`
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
				if snap.Away != nil {
					line += fmt.Sprintf(" mode=%s borrowed=%dGiB", snap.Away.Mode, snap.Away.BorrowedPreemptibleGiB)
				}
				return line
			})
		},
	}
	status.Flags().BoolVar(&statusJSON, "json", false, "print the answer as JSON")

	var awayJSON bool
	away := &cobra.Command{
		Use:   "away",
		Short: "Enter away mode (reclaim desktop memory for preemptible backfill)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/away", []byte("{}"))
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, awayJSON, func() string {
				var st struct {
					Mode                   string `json:"mode"`
					BorrowedPreemptibleGiB int    `json:"borrowed_preemptible_gib"`
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("away: mode=%s borrowed_preemptible=%d GiB", st.Mode, st.BorrowedPreemptibleGiB)
			})
		},
	}
	away.Flags().BoolVar(&awayJSON, "json", false, "print the answer as JSON")

	var backJSON bool
	back := &cobra.Command{
		Use:   "back",
		Short: "Return from away mode (evict borrowed backfill and restore desktop reserve)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/node/back", []byte("{}"))
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, backJSON, func() string {
				var st struct {
					Mode          string   `json:"mode"`
					EvictedJobIDs []string `json:"evicted_job_ids"`
				}
				if err := json.Unmarshal(b, &st); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("back: mode=%s evicted=%d", st.Mode, len(st.EvictedJobIDs))
			})
		},
	}
	back.Flags().BoolVar(&backJSON, "json", false, "print the answer as JSON")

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

	root.AddCommand(status, away, back, taint,
		cordonVerb("cordon", "Mark node unschedulable for new workloads", true),
		cordonVerb("uncordon", "Mark node schedulable again", false),
		drain,
		evacuate,
		linkCmd,
	)
	return root
}
