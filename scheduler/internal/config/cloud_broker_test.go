// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestCheckCloudBrokerWorkloads(t *testing.T) {
	c := &Config{Engines: map[string]*EngineConfig{
		"bridge":   {ImageName: "img"},
		"hostnet":  {ImageName: "img", Network: "host"},
		"hostargs": {ImageName: "img", ExtraRunArgs: []string{"--network", "host"}},
	}}
	if err := c.CheckCloudBrokerWorkloads(false); err != nil {
		t.Fatalf("non-cloud node: %v", err)
	}
	err := c.CheckCloudBrokerWorkloads(true)
	if !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("want refusal, got %v", err)
	}
	for _, name := range []string{"hostnet", "hostargs"} {
		if !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
	if strings.Contains(err.Error(), `"bridge"`) {
		t.Errorf("bridge engine refused: %v", err)
	}
}
