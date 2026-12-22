// SPDX-License-Identifier: Apache-2.0

package config

import "github.com/Work-Fort/Nexus/scheduler/internal/domain"

// NodeTaints returns this node's initial taints: cluster.taints, plus
// domain.TaintCloudBroker on a node with a cloud account (IsCloudBroker), so a
// head never places host-network work or RDMA gang ranks on it.
func (c *Config) NodeTaints() []domain.Taint {
	var out []domain.Taint
	if c == nil {
		return nil
	}
	if c.Cluster != nil {
		for _, tc := range c.Cluster.Taints {
			out = append(out, domain.Taint{Key: tc.Key, Value: tc.Value, Effect: domain.TaintEffect(tc.Effect)})
		}
	}
	return domain.WithCloudBrokerTaint(out, c.IsCloudBroker())
}
