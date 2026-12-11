// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func TestBuildTrustedPeerCheck_IncludesClusterLinks(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Cluster: &config.ClusterConfig{
			Links: []config.ClusterPairConfig{
				{
					Machines: []string{"node-a", "peer-a"},
					Links: []config.ClusterLinkConfig{
						{
							Name:      "direct-0",
							Addresses: []string{"192.0.2.10", "192.0.2.11"},
						},
					},
				},
			},
		},
	}
	cfg.Peers.List = []config.PeerConfig{
		{Name: "peer-a", URL: "http://198.51.100.2:8377"},
	}

	check := buildTrustedPeerCheck(cfg, nil)
	if check == nil {
		t.Fatal("buildTrustedPeerCheck returned nil")
	}

	for _, addr := range []string{"192.0.2.10:51234", "192.0.2.11:51235", "198.51.100.2:41234"} {
		if !check(addr) {
			t.Errorf("check(%q) = false, want true", addr)
		}
	}
	if check("203.0.113.99:41234") {
		t.Error("check(untrusted) = true, want false")
	}
}
