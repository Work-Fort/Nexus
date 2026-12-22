// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestCheckCloudBrokerWorkloads(t *testing.T) {
	c := &Config{Engines: map[string]*EngineConfig{
		"pasta":    {ImageName: "img", Network: "pasta"},
		"bridge":   {ImageName: "img", Network: "bridge"},
		"default":  {ImageName: "img"},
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
	if !errors.Is(err, domain.ErrEngineNetworkOnCloudNode) {
		t.Fatalf("want engine network refusal, got %v", err)
	}
	for _, name := range []string{"bridge", "default"} {
		if !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
	if strings.Contains(err.Error(), `"pasta"`) {
		t.Errorf("pasta engine refused: %v", err)
	}
}
