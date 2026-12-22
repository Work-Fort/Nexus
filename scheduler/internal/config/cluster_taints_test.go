// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestNodeTaintsAddsCloudBrokerTaint(t *testing.T) {
	c := &Config{Cluster: &ClusterConfig{Taints: []TaintConfig{{Key: "gpu", Effect: "NoSchedule"}}}}
	if got := c.NodeTaints(); len(got) != 1 || got[0].Key != "gpu" {
		t.Fatalf("non-broker: %v", got)
	}
	c.Cloud.Accounts = map[string]*CloudAccountConfig{"main": {Provider: "aws"}}
	got := c.NodeTaints()
	if len(got) != 2 || got[1] != domain.TaintCloudBroker {
		t.Fatalf("broker: %v", got)
	}
	if got := (&Config{Cloud: c.Cloud}).NodeTaints(); len(got) != 1 || got[0] != domain.TaintCloudBroker {
		t.Fatalf("broker without cluster block: %v", got)
	}
}
