// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func TestBuildConsensusEndpointPoolPrefersConsensusPeers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Machine.Name = "a"
	cfg.Peers.List = []config.PeerConfig{{Name: "b", URL: "http://192.0.2.2:8377"}}
	cfg.Cluster = &config.ClusterConfig{Consensus: &config.ConsensusConfig{
		NodeID: "a",
		Peers: []config.ConsensusPeerConfig{
			{ID: "b", Address: "http://198.51.100.2:8377", FallbackAddresses: []string{"http://203.0.113.9:8377"}},
		},
	}}
	urls := buildConsensusEndpointPool(cfg).URLs("b")
	if len(urls) != 2 || urls[0] != "http://198.51.100.2:8377" || urls[1] != "http://203.0.113.9:8377" {
		t.Fatalf("urls = %v", urls)
	}
}

func TestBuildConsensusEndpointPoolInheritsPeersList(t *testing.T) {
	cfg := &config.Config{}
	cfg.Machine.Name = "a"
	cfg.Peers.List = []config.PeerConfig{{Name: "b", URL: "http://192.0.2.2:8377", FallbackURLs: []string{"http://203.0.113.9:8377"}}}
	cfg.Cluster = &config.ClusterConfig{Consensus: &config.ConsensusConfig{NodeID: "a"}}
	urls := buildConsensusEndpointPool(cfg).URLs("b")
	if len(urls) != 2 || urls[0] != "http://192.0.2.2:8377" {
		t.Fatalf("urls = %v", urls)
	}
}
