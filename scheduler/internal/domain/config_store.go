// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/json"
	"time"
)

// ConfigSection keys persisted in SQLite.
const (
	ConfigSectionClusterLinks = "cluster_links"
	ConfigSectionBaseline     = "baseline"
	ConfigSectionGPUClocks    = "gpu_clocks"
	ConfigSectionCluster      = "cluster"
	ConfigSectionPeers        = "peers"
	ConfigSectionListen       = "listen"
	ConfigSectionBuilds       = "builds"
	ConfigSectionMemory       = "memory"
	ConfigSectionCloudPools   = "cloud_pools"
	ConfigSectionExec         = "exec" // rootdomain.ExecLimits; read on every exec
)

// DBConfigSnapshot captures the dynamic configuration sections stored in SQLite.
type DBConfigSnapshot struct {
	Tools        map[string]json.RawMessage `json:"tools"`
	Engines      map[string]json.RawMessage `json:"engines"`
	ClusterLinks json.RawMessage            `json:"cluster_links,omitempty"`
	Baseline     json.RawMessage            `json:"baseline,omitempty"`
	GPUClocks    json.RawMessage            `json:"gpu_clocks,omitempty"`
	Cluster      json.RawMessage            `json:"cluster,omitempty"`
	Peers        json.RawMessage            `json:"peers,omitempty"`
	Listen       json.RawMessage            `json:"listen,omitempty"`
	Builds       json.RawMessage            `json:"builds,omitempty"`
	Memory       json.RawMessage            `json:"memory,omitempty"`
	CloudPools   json.RawMessage            `json:"cloud_pools,omitempty"`
	Exec         json.RawMessage            `json:"exec,omitempty"`
	UpdatedAt    *time.Time                 `json:"updated_at,omitempty"`
}

// ConfigStore persists dynamic scheduler configuration (tools, engines, cluster.links,
// baseline, and gpu_clocks) in SQLite so config.yaml stays minimal bootstrap config.
type ConfigStore interface {
	ListConfigTools(ctx context.Context) (map[string]json.RawMessage, error)
	PutConfigTool(ctx context.Context, name string, payload json.RawMessage) error
	DeleteConfigTool(ctx context.Context, name string) error

	ListConfigEngines(ctx context.Context) (map[string]json.RawMessage, error)
	PutConfigEngine(ctx context.Context, name string, payload json.RawMessage) error
	DeleteConfigEngine(ctx context.Context, name string) error

	GetConfigSection(ctx context.Context, section string) (json.RawMessage, bool, error)
	PutConfigSection(ctx context.Context, section string, payload json.RawMessage) error
	DeleteConfigSection(ctx context.Context, section string) error
}
