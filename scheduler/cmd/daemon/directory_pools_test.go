// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

// Directory records re-point both pools live; self and address-less records are skipped,
// removed ones dropped.
func TestApplyDirectoryToPools(t *testing.T) {
	t.Parallel()
	data := transport.NewEndpointPool(map[string][]string{"n2": {"http://192.0.2.2:8377"}, "n6": {"http://192.0.2.6:8377"}})
	raft := transport.NewEndpointPool(nil)
	applyDirectoryToPools("n1", []consensus.ClusterNodeRecord{
		{ID: "n1", Addr: "http://192.0.2.1:8377"},
		{ID: "n2", Addr: "http://198.51.100.2:8377", FallbackAddrs: []string{"http://203.0.113.2:8377"}},
		{ID: "n4", Addr: "http://192.0.2.4:8377"},
		{ID: "n5"},
		{ID: "n6", Removed: true},
	}, data, raft, nil)
	for _, p := range []*transport.EndpointPool{data, raft} {
		if p.Known("n1") || p.Known("n5") || p.Known("n6") {
			t.Fatalf("self, address-less or removed node present: %v", p.Peers())
		}
		if u := p.URLs("n2"); len(u) != 2 || u[0] != "http://198.51.100.2:8377" || u[1] != "http://203.0.113.2:8377" {
			t.Fatalf("n2 urls = %v", u)
		}
		if u := p.URLs("n4"); len(u) != 1 || u[0] != "http://192.0.2.4:8377" {
			t.Fatalf("n4 urls = %v (a node added at run time must be reachable)", u)
		}
	}
}
