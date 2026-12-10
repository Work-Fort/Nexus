// SPDX-License-Identifier: Apache-2.0

// Package misetasks discovers a repository's mise file tasks and `#NEXUS` scheduling headers.
package misetasks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CmdRunner abstracts invoking `mise` in a checkout directory for deterministic tests.
type CmdRunner interface {
	Run(ctx context.Context, dir, name string, args ...string) ([]byte, error)
}

type osCmdRunner struct{}

func (osCmdRunner) Run(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
}

// Discoverer parses `mise tasks info --json` output and each script's `#NEXUS` headers.
type Discoverer struct {
	Cmd CmdRunner
}

type rawMiseTask struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	File        string   `json:"file"`
	Source      string   `json:"source"`
	Depends     []string `json:"depends"`
	DependsPost []string `json:"depends_post"`
	WaitFor     []string `json:"wait_for"`
}

// Discover inspects the repository at repoDir and returns its validated MiseTaskGraph.
func (d *Discoverer) Discover(ctx context.Context, repoDir string) (*domain.MiseTaskGraph, error) {
	runner := d.Cmd
	if runner == nil {
		runner = osCmdRunner{}
	}
	out, err := runner.Run(ctx, repoDir, "mise", "tasks", "info", "--json")
	if err != nil {
		return nil, fmt.Errorf("mise tasks info --json: %w: %s", err, strings.TrimSpace(string(out)))
	}

	var rawTasks []rawMiseTask
	if err := json.Unmarshal(out, &rawTasks); err != nil {
		return nil, fmt.Errorf("parse mise tasks json: %w", err)
	}

	nodes := make([]domain.MiseTaskNode, 0, len(rawTasks))
	for _, rt := range rawTasks {
		filePath := rt.File
		if filePath == "" {
			filePath = rt.Source
		}
		var nexusCfg domain.MiseTaskNexusConfig
		if filePath != "" {
			absPath := filePath
			if !filepath.IsAbs(absPath) {
				absPath = filepath.Join(repoDir, absPath)
			}
			scriptBytes, err := os.ReadFile(absPath)
			if err != nil {
				return nil, fmt.Errorf("read mise task %s (%s): %w", rt.Name, absPath, err)
			}
			nexusCfg, err = domain.ParseNexusHeaders(string(scriptBytes))
			if err != nil {
				return nil, fmt.Errorf("parse #NEXUS headers in task %s: %w", rt.Name, err)
			}
		}
		nodes = append(nodes, domain.MiseTaskNode{
			Name:        rt.Name,
			Description: rt.Description,
			File:        filePath,
			Depends:     rt.Depends,
			DependsPost: rt.DependsPost,
			WaitFor:     rt.WaitFor,
			Nexus:       nexusCfg,
		})
	}
	return domain.BuildTaskGraph(nodes)
}
