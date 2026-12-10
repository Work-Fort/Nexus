// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const nexusHeaderPrefix = "#NEXUS"

// MiseTaskNexusConfig captures scheduling metadata declared in `#NEXUS key=value` comments
// inside a repository's mise file task beside `#MISE` headers.
type MiseTaskNexusConfig struct {
	MemoryGiB    int                      `json:"memory_gib,omitempty"`
	WorkspaceMiB int64                    `json:"workspace_mib,omitempty"`
	Artifacts    []string                 `json:"artifacts,omitempty"`
	Cache        []string                 `json:"cache,omitempty"`
	Devices      []rootdomain.DeviceClass `json:"devices,omitempty"`
	Capabilities []string                 `json:"capabilities,omitempty"`
	TimeoutMin   int                      `json:"timeout_min,omitempty"`
	Tolerations  []string                 `json:"tolerations,omitempty"`
	Preemptible  bool                     `json:"preemptible,omitempty"`
	Shards       int                      `json:"shards,omitempty"`
	Matrix       map[string][]string      `json:"matrix,omitempty"`
}

// ParseNexusHeaders extracts `#NEXUS key=value` scheduling headers from a mise file task script.
func ParseNexusHeaders(src string) (MiseTaskNexusConfig, error) {
	var cfg MiseTaskNexusConfig
	for lineNo, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, nexusHeaderPrefix) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, nexusHeaderPrefix))
		if rest == "" {
			continue
		}
		key, val, ok := strings.Cut(rest, "=")
		if !ok {
			return MiseTaskNexusConfig{}, fmt.Errorf("line %d: #NEXUS header must be key=value: %w", lineNo+1, rootdomain.ErrValidation)
		}
		key = strings.TrimSpace(key)
		val = trimHeaderQuotes(strings.TrimSpace(val))

		switch {
		case key == "memory_gib":
			n, err := parsePositiveInt(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: memory_gib: %w", lineNo+1, err)
			}
			cfg.MemoryGiB = n
		case key == "workspace_mib":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n <= 0 {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: workspace_mib must be positive integer: %w", lineNo+1, rootdomain.ErrValidation)
			}
			cfg.WorkspaceMiB = n
		case key == "artifacts":
			items, err := parseHeaderList(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: artifacts: %w", lineNo+1, err)
			}
			cfg.Artifacts = items
		case key == "cache":
			items, err := parseHeaderList(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: cache: %w", lineNo+1, err)
			}
			cfg.Cache = items
		case key == "devices":
			items, err := parseHeaderList(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: devices: %w", lineNo+1, err)
			}
			for _, item := range items {
				cls := rootdomain.DeviceClass(item)
				switch cls {
				case rootdomain.DeviceClassGPU, rootdomain.DeviceClassNPU, rootdomain.DeviceClassRDMA:
					cfg.Devices = append(cfg.Devices, cls)
				default:
					return MiseTaskNexusConfig{}, fmt.Errorf("line %d: unsupported device class %q: %w", lineNo+1, item, rootdomain.ErrValidation)
				}
			}
		case key == "capabilities":
			items, err := parseHeaderList(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: capabilities: %w", lineNo+1, err)
			}
			for _, item := range items {
				if !capabilityRE.MatchString(item) {
					return MiseTaskNexusConfig{}, fmt.Errorf("line %d: invalid capability %q: %w", lineNo+1, item, rootdomain.ErrValidation)
				}
				cfg.Capabilities = append(cfg.Capabilities, item)
			}
		case key == "timeout" || key == "timeout_min":
			n, err := parsePositiveInt(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: %s: %w", lineNo+1, key, err)
			}
			cfg.TimeoutMin = n
		case key == "tolerations":
			items, err := parseHeaderList(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: tolerations: %w", lineNo+1, err)
			}
			cfg.Tolerations = items
		case key == "preemptible":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: preemptible must be true/false: %w", lineNo+1, rootdomain.ErrValidation)
			}
			cfg.Preemptible = b
		case key == "shards":
			n, err := parsePositiveInt(val)
			if err != nil {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: shards: %w", lineNo+1, err)
			}
			cfg.Shards = n
		case strings.HasPrefix(key, "matrix."):
			axis := strings.TrimSpace(strings.TrimPrefix(key, "matrix."))
			if axis == "" {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: matrix axis name is required: %w", lineNo+1, rootdomain.ErrValidation)
			}
			items, err := parseHeaderList(val)
			if err != nil || len(items) == 0 {
				return MiseTaskNexusConfig{}, fmt.Errorf("line %d: matrix.%s requires at least one value: %w", lineNo+1, axis, rootdomain.ErrValidation)
			}
			if cfg.Matrix == nil {
				cfg.Matrix = make(map[string][]string)
			}
			cfg.Matrix[axis] = items
		default:
			return MiseTaskNexusConfig{}, fmt.Errorf("line %d: unknown #NEXUS key %q: %w", lineNo+1, key, rootdomain.ErrValidation)
		}
	}
	if cfg.MemoryGiB > 0 && cfg.WorkspaceMiB > int64(cfg.MemoryGiB)*1024 {
		return MiseTaskNexusConfig{}, fmt.Errorf("workspace_mib (%d) exceeds memory_gib (%d GiB): %w", cfg.WorkspaceMiB, cfg.MemoryGiB, rootdomain.ErrValidation)
	}
	return cfg, nil
}

func trimHeaderQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parsePositiveInt(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("must be a positive integer: %w", rootdomain.ErrValidation)
	}
	return n, nil
}

func parseHeaderList(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") {
		var items []string
		if err := json.Unmarshal([]byte(s), &items); err != nil {
			return nil, fmt.Errorf("invalid list literal: %w", rootdomain.ErrValidation)
		}
		out := make([]string, 0, len(items))
		for _, it := range items {
			if t := strings.TrimSpace(it); t != "" {
				out = append(out, t)
			}
		}
		return out, nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := trimHeaderQuotes(strings.TrimSpace(p))
		if t != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

// MiseTaskNode represents a discovered mise file task and its graph edges.
type MiseTaskNode struct {
	Name        string              `json:"name"`
	Description string              `json:"description,omitempty"`
	File        string              `json:"file,omitempty"`
	Depends     []string            `json:"depends,omitempty"`
	DependsPost []string            `json:"depends_post,omitempty"`
	WaitFor     []string            `json:"wait_for,omitempty"`
	Nexus       MiseTaskNexusConfig `json:"nexus"`
}

// MiseTaskGraph is a validated DAG of mise tasks grouped into deterministic topological levels.
type MiseTaskGraph struct {
	Tasks  map[string]MiseTaskNode `json:"tasks"`
	Order  []string                `json:"order"`
	levels [][]string
}

// Levels returns tasks grouped into sequential execution waves whose dependencies are satisfied.
func (g *MiseTaskGraph) Levels() [][]string {
	out := make([][]string, len(g.levels))
	for i, lvl := range g.levels {
		out[i] = append([]string(nil), lvl...)
	}
	return out
}

// BuildTaskGraph validates task names and dependencies and computes a topological ordering.
func BuildTaskGraph(nodes []MiseTaskNode) (*MiseTaskGraph, error) {
	tasks := make(map[string]MiseTaskNode, len(nodes))
	adj := make(map[string]map[string]bool, len(nodes))
	indeg := make(map[string]int, len(nodes))

	for _, n := range nodes {
		name := strings.TrimSpace(n.Name)
		if name == "" {
			return nil, fmt.Errorf("mise task name is required: %w", rootdomain.ErrValidation)
		}
		if _, dup := tasks[name]; dup {
			return nil, fmt.Errorf("duplicate mise task %q: %w", name, rootdomain.ErrValidation)
		}
		n.Name = name
		tasks[name] = n
		adj[name] = make(map[string]bool)
		indeg[name] = 0
	}

	addEdge := func(before, after string) error {
		if _, ok := tasks[before]; !ok {
			return fmt.Errorf("task %q references unknown dependency %q: %w", after, before, rootdomain.ErrValidation)
		}
		if _, ok := tasks[after]; !ok {
			return fmt.Errorf("task %q references unknown post-task %q: %w", before, after, rootdomain.ErrValidation)
		}
		if before == after {
			return fmt.Errorf("task %q depends on itself: %w", before, rootdomain.ErrValidation)
		}
		if !adj[before][after] {
			adj[before][after] = true
			indeg[after]++
		}
		return nil
	}

	for _, n := range tasks {
		for _, dep := range n.Depends {
			if err := addEdge(dep, n.Name); err != nil {
				return nil, err
			}
		}
		for _, dep := range n.WaitFor {
			if err := addEdge(dep, n.Name); err != nil {
				return nil, err
			}
		}
		for _, post := range n.DependsPost {
			if err := addEdge(n.Name, post); err != nil {
				return nil, err
			}
		}
	}

	var queue []string
	for name, deg := range indeg {
		if deg == 0 {
			queue = append(queue, name)
		}
	}
	sort.Strings(queue)

	var order []string
	var levels [][]string
	for len(queue) > 0 {
		level := append([]string(nil), queue...)
		levels = append(levels, level)
		var next []string
		for _, cur := range level {
			order = append(order, cur)
			for nxt := range adj[cur] {
				indeg[nxt]--
				if indeg[nxt] == 0 {
					next = append(next, nxt)
				}
			}
		}
		sort.Strings(next)
		queue = next
	}

	if len(order) != len(tasks) {
		return nil, fmt.Errorf("mise task graph contains a dependency cycle: %w", rootdomain.ErrValidation)
	}
	return &MiseTaskGraph{
		Tasks:  tasks,
		Order:  order,
		levels: levels,
	}, nil
}
