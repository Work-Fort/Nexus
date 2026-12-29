// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/completions"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// CommandsPath is the path of the declarative slash-command manifest that /ui/health
// advertises as commands_path.
const CommandsPath = "/v1/commands"

// The completion endpoints of /job and /vm (SlashCommand.completions_endpoint).
const (
	JobCompletionsPath = "/v1/commands/completions/jobs"
	VMCompletionsPath  = "/v1/commands/completions/vms"
)

// jobCompletionScan is how many of the newest jobs the viewer may read a query searches;
// an exact id is found beyond them too.
const jobCompletionScan = 500

// commandManifest is the answer of CommandsPath: a workfort.common.v1.SlashCommandManifest.
// /job and /vm complete their argument at JobCompletionsPath and VMCompletionsPath, which
// answer only what the viewer may see. Shareable is written explicitly, because an absent
// value means true.
func commandManifest() *commonv1.SlashCommandManifest {
	return &commonv1.SlashCommandManifest{
		Version: 1,
		Commands: []*commonv1.SlashCommand{
			{
				Name:        "cluster",
				Description: "Show Nexus cluster, queue, and node status summary",
				Usage:       "/cluster",
				Shareable:   proto.Bool(true),
				Action: &commonv1.SlashCommandAction{
					Kind:     "markdown",
					Endpoint: CommandsPath + "/cluster",
				},
			},
			{
				Name:        "machines",
				Description: "Open Nexus machines and hardware overview",
				Usage:       "/machines",
				Shareable:   proto.Bool(false),
				Action: &commonv1.SlashCommandAction{
					Kind:  "navigate",
					Route: "/machines",
				},
			},
			{
				Name:                "job",
				Description:         "Open a Nexus job",
				Usage:               "/job <id>",
				ArgPlaceholder:      "job",
				RequiresArg:         true,
				Shareable:           proto.Bool(false),
				CompletionsEndpoint: proto.String(JobCompletionsPath),
				Action: &commonv1.SlashCommandAction{
					Kind:       "navigate",
					Route:      "/jobs/{arg}",
					EmptyRoute: "/jobs",
				},
			},
			{
				Name:                "vm",
				Description:         "Open a Nexus microVM",
				Usage:               "/vm <name>",
				ArgPlaceholder:      "vm",
				RequiresArg:         true,
				Shareable:           proto.Bool(false),
				CompletionsEndpoint: proto.String(VMCompletionsPath),
				Action: &commonv1.SlashCommandAction{
					Kind:       "navigate",
					Route:      "/vms/{arg}",
					EmptyRoute: "/vms",
				},
			},
		},
	}
}

func registerCommandRoutes(mux *http.ServeMux, svc *service.Service) {
	mux.HandleFunc("GET "+CommandsPath, func(w http.ResponseWriter, _ *http.Request) {
		writeCommandJSON(w, "no-cache", commandManifest())
	})
	// The cluster command's answer is a workfort.common.v1.SlashCommandAnswer.
	mux.HandleFunc("GET "+CommandsPath+"/cluster", func(w http.ResponseWriter, r *http.Request) {
		writeCommandJSON(w, "no-store", &commonv1.SlashCommandAnswer{
			Title:     "Nexus Cluster Status",
			Body:      proto.String(clusterStatusMarkdown(r.Context(), svc)),
			Shareable: proto.Bool(true),
		})
	})
	mux.HandleFunc("GET "+JobCompletionsPath, func(w http.ResponseWriter, r *http.Request) {
		q, err := completions.Parse(r)
		if err != nil {
			completions.BadRequest(w, err)
			return
		}
		completions.Write(w, jobCompletions(r.Context(), svc, q))
	})
}

// jobCompletions suggests the ordinary jobs the viewer may read (the service's read scope:
// the submitter, readers of every job and project oversight). Isolated jobs live apart and
// are never suggested.
func jobCompletions(ctx context.Context, svc *service.Service, q completions.Query) []*commonv1.SlashCommandCompletion {
	if svc == nil {
		return nil
	}
	var cands []completions.Candidate
	if q.Q != "" {
		// the exact id first, also when it is older than the scanned jobs; Get refuses a job
		// the viewer may not read
		if d, err := svc.Get(ctx, q.Q); err == nil && d != nil && d.Job != nil {
			cands = append(cands, jobCandidate(d.Job))
		}
	}
	jobs, _, err := svc.List(ctx, domain.JobFilter{Limit: jobCompletionScan})
	if err == nil {
		for _, j := range jobs {
			cands = append(cands, jobCandidate(j))
		}
	}
	return completions.Rank(q.Q, cands, q.Limit)
}

func jobCandidate(j *domain.Job) completions.Candidate {
	state := j.State.String()
	return completions.Candidate{
		Keys: []string{j.ID},
		Item: &commonv1.SlashCommandCompletion{
			Id:       j.ID,
			Label:    completions.Clean(j.ID, 120),
			Subtitle: completions.Clean(j.Owner, 120),
			Badge:    state,
			Tone:     completions.Tone(state),
			Route:    "/jobs/" + url.PathEscape(j.ID),
		},
	}
}

func writeCommandJSON(w http.ResponseWriter, cacheControl string, m proto.Message) {
	body, err := wire.Marshal(m)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write(append(body, '\n'))
}

// mdCode renders s as inline code, safe for Markdown.
func mdCode(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '`' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "-"
	}
	return "`" + s + "`"
}

// clusterStatusMarkdown summarizes node, queue and cluster state with aggregate counts
// only: no job titles, arguments, owners or addresses, so the answer may be shared to a
// channel.
func clusterStatusMarkdown(ctx context.Context, svc *service.Service) string {
	var b strings.Builder
	if svc == nil {
		b.WriteString("**Node:** `local`\n\nNo scheduler is running on this daemon.\n")
		return b.String()
	}
	ns := svc.NodeStatus(ctx)
	name := strings.TrimSpace(ns.Name)
	if name == "" {
		name = "local"
	}
	fmt.Fprintf(&b, "**Node:** %s\n\n", mdCode(name))

	var flags []string
	if ns.Schedule.Cordoned {
		flags = append(flags, "cordoned")
	}
	if ns.Schedule.Ephemeral {
		flags = append(flags, "ephemeral")
	}
	if ns.Lend != nil && ns.Lend.Mode == rootdomain.ModeLending {
		flags = append(flags, "lending memory")
	}
	if len(ns.Schedule.Taints) > 0 {
		flags = append(flags, fmt.Sprintf("%d taint(s)", len(ns.Schedule.Taints)))
	}
	if len(flags) == 0 {
		flags = append(flags, "schedulable")
	}
	fmt.Fprintf(&b, "- **Governance:** %s\n", strings.Join(flags, ", "))

	if ns.Consensus.Enabled {
		role := "follower"
		if ns.Consensus.Leader {
			role = "leader"
		}
		leader := strings.TrimSpace(ns.Consensus.LeaderID)
		if leader == "" {
			leader = "none"
		}
		fmt.Fprintf(&b, "- **Consensus:** %s, term %d, leader %s\n", role, ns.Consensus.Term, mdCode(leader))
	} else {
		b.WriteString("- **Consensus:** standalone\n")
	}

	b.WriteString("\n### Queue\n\n")
	q, err := svc.Queue(ctx)
	if err != nil || q == nil {
		b.WriteString("Queue state is unavailable.\n")
	} else {
		running := 0
		for _, st := range domain.AllJobStates() {
			if st.Active() && st != domain.JobPaused {
				running += q.Counts[st.String()]
			}
		}
		fmt.Fprintf(&b, "- **Running:** %d\n", running)
		fmt.Fprintf(&b, "- **Queued:** %d\n", q.Counts[domain.JobPending.String()])
		fmt.Fprintf(&b, "- **Paused:** %d\n", q.Counts[domain.JobPaused.String()])
		switch {
		case q.Halted != "":
			fmt.Fprintf(&b, "- **State:** halted (%s)\n", mdCode(q.Halted))
			if len(q.HeldLanes) > 0 {
				fmt.Fprintf(&b, "- **Held lanes:** %s\n", strings.Join(q.HeldLanes, ", "))
			}
		case q.Paused:
			b.WriteString("- **State:** paused\n")
		default:
			b.WriteString("- **State:** active\n")
		}
		if q.Engine != nil && q.Engine.Name != "" {
			fmt.Fprintf(&b, "- **Engine:** %s\n", mdCode(q.Engine.Name))
		}
		if q.Cluster != nil {
			up := 0
			for _, m := range q.Cluster.Members {
				if m.Up {
					up++
				}
			}
			fmt.Fprintf(&b, "- **Cluster queue:** %d waiting, %d placed\n", len(q.Cluster.Unplaced), len(q.Cluster.Placed))
			fmt.Fprintf(&b, "- **Members:** %d up of %d\n", up, len(q.Cluster.Members))
		}
	}

	var lines []string
	if ns.Consensus.Enabled {
		if cs, err := svc.ClusterState(); err == nil {
			if n := len(cs.Nodes); n > 0 {
				lines = append(lines, fmt.Sprintf("- **Replicated nodes:** %d", n))
			}
			if n := len(cs.Jobs); n > 0 {
				lines = append(lines, fmt.Sprintf("- **Replicated jobs:** %d", n))
			}
		}
	}
	if n := len(ns.ClusterLinks); n > 0 {
		lines = append(lines, fmt.Sprintf("- **Links:** %d", n))
	}
	if len(lines) > 0 {
		b.WriteString("\n### Cluster\n\n")
		b.WriteString(strings.Join(lines, "\n"))
		b.WriteString("\n")
	}
	return b.String()
}
