// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
)

// statelessResultsRoot stands for results_root on a stateless broker. Job records keep the
// paths of their logs and outputs relative to it, and the store behind domain.OutputStore
// reads those names from the database and object storage. Nothing ever creates it.
const statelessResultsRoot = "/nexus-stateless"

// ErrStateless is in every refusal of an option a stateless broker cannot have.
var ErrStateless = errors.New("scheduler.stateless keeps nothing on this machine's disk")

// IsStateless reports whether this node is a stateless cloud broker (scheduler.stateless).
func (c *Config) IsStateless() bool { return c != nil && c.Stateless }

// ResultsDir is the directory the jobs' results are under: results_root, or on a stateless
// broker a name that is never created.
func (c *Config) ResultsDir() string {
	if c.IsStateless() {
		return statelessResultsRoot
	}
	return c.ResultsRoot
}

// CheckStateless refuses every option that would put something on the local disk of a
// stateless broker; nil when scheduler.stateless is off. It reads only the configuration, so
// it can run before any file is opened.
func (c *Config) CheckStateless() error {
	if !c.IsStateless() {
		return nil
	}
	var bad []string
	refuse := func(set bool, what string) {
		if set {
			bad = append(bad, what)
		}
	}
	refuse(c.AllowsLocalWorkloads(), "local_workloads must be false")
	refuse(!c.PostgresDB(), "db must be a postgres:// URL")
	refuse(c.Cluster != nil && c.Cluster.Consensus != nil && c.Cluster.Consensus.Enabled, "cluster.consensus.enabled must be false (its log is on disk)")
	refuse(c.Ntfy.SinkFile != "", "ntfy.sink_file must be empty")
	refuse(c.ResultsRoot != "", "results_root must be empty (results go to the database and object storage)")
	refuse(c.Blobs.Backend != "", "blobs.backend must be empty (results go to the pools' object storage)")
	refuse(c.Builds != nil && c.Builds.WorkspaceRoot != "", "builds.workspace_root must be empty")
	refuse(c.Machine.Kind != "" && c.Machine.Kind != "local", "machine.kind must be local")
	refuse(c.Runner.ContainerSocket != "" || c.Runner.StepLaunch == "container", "runner.container_socket must be empty and runner.step_launch not container")
	refuse(c.Auth != nil && strings.TrimSpace(c.Auth.PolicyCacheFile) != "", "auth.policy_cache_file must be empty")
	refuse(c.Caches != nil && (c.Caches.GoCacheDir != "" || c.Caches.SharedCheckoutDir != ""), "caches.gocache_dir and caches.shared_checkout_dir must be empty")
	refuse(c.Storage != nil && (len(c.Storage.ReplicationReceiveRoots) > 0 || c.Storage.ReplicationStatePath != "" || len(c.Storage.NFSMounts) > 0),
		"storage must name no replication path and no NFS mount")
	refuse(c.Disk.Tiering.Enabled || len(c.Disk.Tiering.AcceptInto) > 0, "disk.tiering must be off")
	refuse(c.Isolated.TrustedFixtureHarness.Enabled, "isolated.trusted_fixture_harness must be off")
	if len(bad) == 0 {
		return nil
	}
	return errors.Join(ErrStateless, errors.New("config: "+strings.Join(bad, "; ")))
}

// CloudLogsConfig is how a stateless broker moves the logs of cloud steps from the database to
// the pool's object storage.
type CloudLogsConfig struct {
	// SegmentKiB: a step's log moves to an object each time this much of it is in the
	// database, and when the step ends (64 to 65536; default 1024).
	SegmentKiB int `koanf:"segment_kib"`
	// MaxBacklogMiB bounds what all logs together hold in the database. At the bound no more
	// is read from the provider, which keeps it, until some has moved (4 to 65536; default 256).
	MaxBacklogMiB int `koanf:"max_backlog_mib"`
}

func (l CloudLogsConfig) validate() error {
	switch {
	case l.SegmentKiB != 0 && (l.SegmentKiB < 64 || l.SegmentKiB > 65536):
		return errors.New("config: cloud_logs.segment_kib: 64 to 65536")
	case l.MaxBacklogMiB != 0 && (l.MaxBacklogMiB < 4 || l.MaxBacklogMiB > 65536):
		return errors.New("config: cloud_logs.max_backlog_mib: 4 to 65536")
	}
	return nil
}
