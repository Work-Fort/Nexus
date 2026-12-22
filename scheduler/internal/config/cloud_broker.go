// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"sort"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// CheckCloudBrokerWorkloads refuses, on a node with a cloud account, every
// configured workload that would share the host network, which can reach the
// instance metadata service and which no firewall rule can separate from the
// daemon: host-network engines (network: host, or --network host in extra run
// args), build profiles with network: host, and RDMA (rdma.enabled: gang ranks
// always run on the host network). It returns nil when cloudNode is false.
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
		if err := rootdomain.CheckHostNetworkAllowed(true, e.Settings().UsesHostNetwork() || e.Settings().JoinsOtherNetNS(), "engine", k); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Builds != nil {
		names := make([]string, 0, len(c.Builds.Profiles))
		for n := range c.Builds.Profiles {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			p := c.Builds.Profiles[n]
			if p == nil {
				continue
			}
			if err := rootdomain.CheckHostNetworkAllowed(true, strings.EqualFold(strings.TrimSpace(p.Network), "host"), "build profile", n); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if c.RDMA != nil && c.RDMA.Enabled {
		errs = append(errs, rootdomain.CheckHostNetworkAllowed(true, true, "rdma gang", "rdma.enabled"))
	}
	return errors.Join(errs...)
}

// IsCloudBroker reports whether this node holds a cloud account (any
// cloud.accounts entry): it brokers the cloud pools of those accounts, so the
// metadata block and the host-network refusals apply.
func (c *Config) IsCloudBroker() bool {
	return c != nil && len(c.Cloud.Accounts) > 0
}
