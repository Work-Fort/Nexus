// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// CheckCloudBrokerWorkloads refuses, on a node with a cloud account, what in this
// node's own config would share the host network on it, which can reach the
// instance metadata service: RDMA (rdma.enabled: gang ranks always run on the host
// network), and a worker engine that a head engine pins to this machine
// (worker.peer names machine.name) when a cloud broker refuses that engine
// (domain.EngineSettings.CloudBrokerRefusal). It returns nil when cloudNode is false.
//
// Engine and build-profile definitions are not refused: they are shared across a
// cluster, and a broker node never runs the ones it can't isolate. Placement keeps
// them off it (the cloud-broker taint, domain.CloudBrokerAdmits) and the launch
// paths refuse them there (the runner for engines, RuntimeRouter.Run for
// host-network workloads, the gang placement check for RDMA ranks).
func (c *Config) CheckCloudBrokerWorkloads(cloudNode bool) error {
	if !cloudNode || c == nil {
		return nil
	}
	var errs []error
	if c.RDMA != nil && c.RDMA.Enabled {
		errs = append(errs, rootdomain.CheckHostNetworkAllowed(true, true, "rdma gang", "rdma.enabled"))
	}
	if self := strings.TrimSpace(c.Machine.Name); self != "" {
		keys := make([]string, 0, len(c.Engines))
		for k := range c.Engines {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e := c.Engines[k]
			if e == nil || e.Worker == nil || e.Worker.Peer != self {
				continue
			}
			for _, wk := range keys {
				w := c.Engines[wk]
				if w == nil || w.Settings().Name != e.Worker.Engine {
					continue
				}
				if err := w.Settings().CloudBrokerRefusal(wk); err != nil {
					errs = append(errs, fmt.Errorf("engine %q pins its worker to this machine: %w", k, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// IsCloudBroker reports whether this node holds a cloud account (any
// cloud.accounts entry): it brokers the cloud pools of those accounts, so the
// metadata block and the host-network refusals apply.
func (c *Config) IsCloudBroker() bool {
	return c != nil && len(c.Cloud.Accounts) > 0
}

// AllowsLocalWorkloads reports whether this node runs local workloads
// (scheduler.local_workloads, default true).
func (c *Config) AllowsLocalWorkloads() bool {
	return c == nil || c.LocalWorkloads == nil || *c.LocalWorkloads
}

// NeedsMetadataBlock reports whether this node must install the instance metadata
// block: a cloud broker that runs local workloads. A broker-only node
// (local_workloads: false) runs nothing local that could reach the metadata service.
func (c *Config) NeedsMetadataBlock() bool {
	return c.IsCloudBroker() && c.AllowsLocalWorkloads()
}
