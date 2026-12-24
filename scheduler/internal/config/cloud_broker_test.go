// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Engine and build-profile definitions are shared across a cluster: a broker node does
// not refuse them, since placement and launch keep them off it.
func TestCheckCloudBrokerWorkloadsAcceptsSharedDefinitions(t *testing.T) {
	c := &Config{Engines: map[string]*EngineConfig{
		"pasta":    {ImageName: "img", Network: "pasta"},
		"bridge":   {ImageName: "img", Network: "bridge"},
		"default":  {ImageName: "img"},
		"hostnet":  {ImageName: "img", Network: "host"},
		"hostargs": {ImageName: "img", ExtraRunArgs: []string{"--network", "host"}},
		"netns":    {ImageName: "img", Network: "container:other"},
	}, Builds: &BuildsConfig{Profiles: map[string]*BuildProfileConfig{
		"plain":   {Image: "img"},
		"hostnet": {Image: "img", Network: "host"},
	}}}
	for _, cloud := range []bool{false, true} {
		if err := c.CheckCloudBrokerWorkloads(cloud); err != nil {
			t.Fatalf("cloud=%v: %v", cloud, err)
		}
	}
}

// A head engine that pins its worker to this broker machine refuses a worker engine the
// broker can't isolate; one pinned elsewhere, or an isolated worker, passes.
func TestCheckCloudBrokerWorkloadsRefusesWorkerPinnedHere(t *testing.T) {
	c := &Config{Engines: map[string]*EngineConfig{
		"head":       {ImageName: "img", Network: "pasta", Worker: &WorkerConfig{Peer: "broker", Engine: "rpc-worker"}},
		"rpc_worker": {Name: "rpc-worker", ImageName: "img", Network: "host", Role: "worker"},
	}}
	c.Machine.Name = "other"
	if err := c.CheckCloudBrokerWorkloads(true); err != nil {
		t.Fatalf("worker pinned to another machine: %v", err)
	}
	c.Machine.Name = "broker"
	err := c.CheckCloudBrokerWorkloads(true)
	if !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) || !strings.Contains(err.Error(), `engine "head"`) {
		t.Fatalf("host-network worker pinned to the broker: %v", err)
	}
	c.Engines["rpc_worker"].Network = "pasta"
	if err := c.CheckCloudBrokerWorkloads(true); err != nil {
		t.Fatalf("pasta worker pinned to the broker: %v", err)
	}
}
