// SPDX-License-Identifier: Apache-2.0
package dtlto

import (
	"context"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/dtlto"
)

// Config configures a DTLTO distributor invocation from CLI flags.
type Config struct {
	JobsPath       string
	ServerURL      string
	ForceLocal     bool
	BatchSize      int
	Concurrency    int
	ToolchainImage string
	GroupID        string
	ServerProfile  string
	ToolName       string
}

// Run executes the DTLTO job file either locally or against a remote Nexus daemon.
func Run(ctx context.Context, cfg Config) error {
	var execImpl dtlto.ShardExecutor
	targetServer := strings.TrimSpace(cfg.ServerURL)
	if cfg.ForceLocal || targetServer == "" {
		execImpl = &dtlto.LocalShardExecutor{Concurrency: cfg.Concurrency}
	} else {
		execImpl = &dtlto.RemoteClusterExecutor{
			ServerURL:     targetServer,
			ServerProfile: cfg.ServerProfile,
			ToolName:      cfg.ToolName,
		}
	}

	dist := &dtlto.Distributor{Executor: execImpl}
	_, err := dist.RunFile(ctx, cfg.JobsPath, dtlto.Options{
		GroupID:        cfg.GroupID,
		ToolchainImage: cfg.ToolchainImage,
		BatchSize:      cfg.BatchSize,
		MaxParallel:    cfg.Concurrency,
	})
	return err
}
