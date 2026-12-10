// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"maps"
	"sort"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// JobGroupSpec submits a mise task DAG to fan out over matrices, shards, and cluster nodes
// sharing a single read-only source checkout per machine.
type JobGroupSpec struct {
	GroupID        string         `json:"group_id"`
	Owner          string         `json:"owner"`
	RepoURL        string         `json:"repo_url"`
	Commit         string         `json:"commit"`
	ToolchainImage string         `json:"toolchain_image"`
	Tasks          []MiseTaskNode `json:"tasks"`
	TargetTasks    []string       `json:"target_tasks,omitempty"`
}

// ExpandedJob is one concrete matrix+shard job instance derived from a MiseTaskNode.
type ExpandedJob struct {
	ID           string              `json:"id"`
	GroupID      string              `json:"group_id"`
	TaskName     string              `json:"task_name"`
	DependsOn    []string            `json:"depends_on,omitempty"`
	MatrixValues map[string]string   `json:"matrix_values,omitempty"`
	ShardIndex   int                 `json:"shard_index,omitempty"`
	ShardTotal   int                 `json:"shard_total,omitempty"`
	Nexus        MiseTaskNexusConfig `json:"nexus"`
}

// JobGroupPlan holds the expanded concrete jobs and dependency map for a JobGroupSpec.
type JobGroupPlan struct {
	GroupID        string                 `json:"group_id"`
	Owner          string                 `json:"owner"`
	RepoURL        string                 `json:"repo_url"`
	Commit         string                 `json:"commit"`
	ToolchainImage string                 `json:"toolchain_image"`
	Jobs           []ExpandedJob          `json:"jobs"`
	ByID           map[string]ExpandedJob `json:"by_id"`
}

// ExpandJobGroup resolves target dependencies and fans out matrix combinations and shards into
// individual ExpandedJobs with transitive dependencies rewired across all upstream expansions.
func ExpandJobGroup(spec JobGroupSpec) (*JobGroupPlan, error) {
	if strings.TrimSpace(spec.GroupID) == "" {
		return nil, fmt.Errorf("group_id is required: %w", rootdomain.ErrValidation)
	}
	if strings.TrimSpace(spec.RepoURL) == "" || strings.TrimSpace(spec.Commit) == "" {
		return nil, fmt.Errorf("repo_url and commit are required: %w", rootdomain.ErrValidation)
	}
	graph, err := BuildTaskGraph(spec.Tasks)
	if err != nil {
		return nil, err
	}

	upstream := buildUpstreamMap(graph)
	keep, err := selectTargetSubgraph(graph, upstream, spec.TargetTasks)
	if err != nil {
		return nil, err
	}

	expandedByTask := make(map[string][]string, len(keep))
	plan := &JobGroupPlan{
		GroupID:        spec.GroupID,
		Owner:          spec.Owner,
		RepoURL:        spec.RepoURL,
		Commit:         spec.Commit,
		ToolchainImage: spec.ToolchainImage,
		ByID:           make(map[string]ExpandedJob),
	}

	for _, taskName := range graph.Order {
		if !keep[taskName] {
			continue
		}
		node := graph.Tasks[taskName]
		var deps []string
		for _, up := range upstream[taskName] {
			if !keep[up] {
				continue
			}
			deps = append(deps, expandedByTask[up]...)
		}
		sort.Strings(deps)

		combos := matrixCartesian(node.Nexus.Matrix)
		shards := max(node.Nexus.Shards, 1)
		safeTask := sanitizeTaskIDPart(taskName)

		var ids []string
		for mIdx, mv := range combos {
			for sIdx := range shards {
				id := fmt.Sprintf("%s.%s", spec.GroupID, safeTask)
				if len(combos) > 1 {
					id += fmt.Sprintf(".m%d", mIdx)
				}
				if shards > 1 {
					id += fmt.Sprintf(".s%d", sIdx)
				}
				var clonedMV map[string]string
				if len(mv) > 0 {
					clonedMV = make(map[string]string, len(mv))
					maps.Copy(clonedMV, mv)
				}
				ej := ExpandedJob{
					ID:           id,
					GroupID:      spec.GroupID,
					TaskName:     taskName,
					DependsOn:    append([]string(nil), deps...),
					MatrixValues: clonedMV,
					ShardIndex:   sIdx,
					ShardTotal:   shards,
					Nexus:        node.Nexus,
				}
				if shards == 1 {
					ej.ShardIndex = 0
					ej.ShardTotal = 0
				}
				plan.Jobs = append(plan.Jobs, ej)
				plan.ByID[id] = ej
				ids = append(ids, id)
			}
		}
		expandedByTask[taskName] = ids
	}

	return plan, nil
}

func buildUpstreamMap(g *MiseTaskGraph) map[string][]string {
	sets := make(map[string]map[string]bool, len(g.Tasks))
	for name := range g.Tasks {
		sets[name] = make(map[string]bool)
	}
	for _, n := range g.Tasks {
		for _, d := range n.Depends {
			sets[n.Name][d] = true
		}
		for _, w := range n.WaitFor {
			sets[n.Name][w] = true
		}
		for _, post := range n.DependsPost {
			sets[post][n.Name] = true
		}
	}
	out := make(map[string][]string, len(sets))
	for k, m := range sets {
		list := make([]string, 0, len(m))
		for dep := range m {
			list = append(list, dep)
		}
		sort.Strings(list)
		out[k] = list
	}
	return out
}

func selectTargetSubgraph(g *MiseTaskGraph, upstream map[string][]string, targets []string) (map[string]bool, error) {
	keep := make(map[string]bool, len(g.Tasks))
	if len(targets) == 0 {
		for name := range g.Tasks {
			keep[name] = true
		}
		return keep, nil
	}
	var stack []string
	for _, t := range targets {
		if _, ok := g.Tasks[t]; !ok {
			return nil, fmt.Errorf("unknown target task %q: %w", t, rootdomain.ErrValidation)
		}
		if !keep[t] {
			keep[t] = true
			stack = append(stack, t)
		}
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, up := range upstream[cur] {
			if !keep[up] {
				keep[up] = true
				stack = append(stack, up)
			}
		}
	}
	return keep, nil
}

func matrixCartesian(matrix map[string][]string) []map[string]string {
	if len(matrix) == 0 {
		return []map[string]string{nil}
	}
	axes := make([]string, 0, len(matrix))
	for k := range matrix {
		axes = append(axes, k)
	}
	sort.Strings(axes)

	combos := []map[string]string{{}}
	for _, axis := range axes {
		vals := matrix[axis]
		if len(vals) == 0 {
			continue
		}
		var next []map[string]string
		for _, base := range combos {
			for _, val := range vals {
				cp := make(map[string]string, len(base)+1)
				maps.Copy(cp, base)
				cp[axis] = val
				next = append(next, cp)
			}
		}
		combos = next
	}
	return combos
}

func sanitizeTaskIDPart(name string) string {
	return strings.NewReplacer(":", "_", "/", "_", " ", "_").Replace(name)
}
