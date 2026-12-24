// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

// With consensus on, PUT /v1/config/cloud_pools writes only through Raft. A restart must
// see those pools before cfg.Validate, or a cloud:<pool> build profile fails startup.
func TestOverlayReplicatedCloudPoolsBeforeValidate(t *testing.T) {
	dir := t.TempDir()
	st, err := consensus.OpenSQLiteRaftStorage(filepath.Join(dir, "raft.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := consensus.NewClusterFSM(st.DB()); err != nil {
		t.Fatal(err)
	}
	body := `{"burst":{"account":"main","provider":"aws-batch","max_concurrent":4}}`
	if _, err := st.DB().Exec(`INSERT INTO cluster_config(section, body_json, updated_at) VALUES ('cloud_pools', ?, 1)`, body); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	if err := overlayReplicatedCloudPools(cfg, nil); err != nil || len(cfg.CloudPools) != 0 {
		t.Fatalf("no consensus: pools=%v err=%v", cfg.CloudPools, err)
	}

	cfg.Cluster = &config.ClusterConfig{Consensus: &config.ConsensusConfig{Enabled: true, StateDir: dir}}
	if err := overlayReplicatedCloudPools(cfg, nil); err != nil {
		t.Fatal(err)
	}
	p := cfg.CloudPools["burst"]
	if p == nil || p.Account != "main" || p.MaxConcurrent != 4 {
		t.Fatalf("replicated pool not loaded: %+v", cfg.CloudPools)
	}

	// a fresh node (no raft.db yet) keeps the SQLite overlay's pools
	cfg2 := &config.Config{Cluster: &config.ClusterConfig{Consensus: &config.ConsensusConfig{Enabled: true, StateDir: t.TempDir()}}}
	if err := overlayReplicatedCloudPools(cfg2, nil); err != nil || cfg2.CloudPools != nil {
		t.Fatalf("fresh node: pools=%v err=%v", cfg2.CloudPools, err)
	}
}
