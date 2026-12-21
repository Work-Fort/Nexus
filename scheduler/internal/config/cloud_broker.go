// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"sort"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// CheckCloudBrokerWorkloads refuses, on a node with a cloud account, every
// configured workload that would share the host network: host-network engines
// (network: host, or --network host in extra run args) can reach the instance
// metadata service, which no firewall rule can separate from the daemon. It
// returns nil when cloudNode is false.
func (c *Config) CheckCloudBrokerWorkloads(cloudNode bool) error {
	if !cloudNode || c == nil {
		return nil
	}
	keys := make([]string, 0, len(c.Engines))
	for k := range c.Engines {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var errs []error
	for _, k := range keys {
		e := c.Engines[k]
		if e == nil {
			continue
		}
		if err := rootdomain.CheckHostNetworkAllowed(true, e.Settings().UsesHostNetwork(), "engine", k); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
