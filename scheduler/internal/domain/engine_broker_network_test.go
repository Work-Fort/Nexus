// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"
)

func TestCheckCloudBrokerNetwork(t *testing.T) {
	cases := []struct {
		network string
		extra   []string
		ok      bool
	}{
		{"pasta", nil, true},
		{"slirp4netns", nil, true},
		{"none", nil, true},
		{"pasta:-T,8080", nil, true},
		{"", []string{"--network=pasta"}, true},
		{"", []string{"--net", "slirp4netns:port_handler=slirp4netns"}, true},
		{"", nil, false},
		{"bridge", nil, false},
		{"private", nil, false},
		{"mynet", nil, false},
		{"pasta", []string{"--network", "mynet"}, false},
		{"pasta,mynet", nil, false},
		{"", []string{"--network=bridge"}, false},
	}
	for _, c := range cases {
		e := &EngineSettings{Name: "e", Network: c.network, ExtraRunArgs: c.extra}
		err := e.CheckCloudBrokerNetwork("e")
		if c.ok != (err == nil) {
			t.Errorf("network %q extra %v: err=%v, want ok=%v", c.network, c.extra, err, c.ok)
		}
		if err != nil && !errors.Is(err, ErrEngineNetworkOnCloudNode) {
			t.Errorf("network %q: error %v is not ErrEngineNetworkOnCloudNode", c.network, err)
		}
	}
}
