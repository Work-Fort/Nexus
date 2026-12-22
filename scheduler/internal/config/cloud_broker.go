// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// CheckCloudBrokerWorkloads refuses, on a node with a cloud account, every
// configured workload that would share the host network, which can reach the
// instance metadata service and which no firewall rule can separate from the
// daemon: host-network engines (network: host, or --network host in extra run
// args), engines on any network other than pasta, slirp4netns or none (bridge
// and named networks send through the shared rootless netns), build profiles with network: host, and RDMA (rdma.enabled: gang ranks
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
			continue
		}
		if err := e.Settings().CheckCloudBrokerNetwork(k); err != nil {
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
	if lister := EngineNetworkDrivers; lister != nil && len(keys) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), engineNetworkDriversTimeout)
		drivers, err := lister(ctx)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("list podman network drivers: %w", err))
		} else {
			errs = append(errs, c.CheckEngineNetworkDrivers(drivers))
		}
	}
	return errors.Join(errs...)
}

// EngineNetworkDrivers, when set, maps each macvlan or ipvlan Podman network
// name on this host to its driver. CheckCloudBrokerWorkloads (config check,
// start, and every PUT through ValidateSnapshot) then refuses engines attaching
// one. The daemon sets it; nil (the default, and in tests) skips the lookup.
var EngineNetworkDrivers func(ctx context.Context) (map[string]string, error)

const engineNetworkDriversTimeout = 10 * time.Second

// CheckEngineNetworkDrivers refuses every configured engine that attaches a
// network whose driver (from drivers, network name to driver) is macvlan or
// ipvlan: its traffic bypasses the forward-chain metadata block.
func (c *Config) CheckEngineNetworkDrivers(drivers map[string]string) error {
	if c == nil || len(drivers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(c.Engines))
	for k, e := range c.Engines {
		if e != nil {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var errs []error
	for _, k := range keys {
		for _, n := range c.Engines[k].Settings().NetworkNames() {
			if d, ok := drivers[n]; ok {
				errs = append(errs, rootdomain.CheckNetworkDriverAllowed(true, d, "engine", k))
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
