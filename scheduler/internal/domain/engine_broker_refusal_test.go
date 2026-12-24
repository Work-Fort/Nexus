// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestEngineCloudBrokerRefusal(t *testing.T) {
	host := []*EngineSettings{
		{Network: "host"},
		{ExtraRunArgs: []string{"--network=host"}},
		{Network: "ns:/proc/1/ns/net"},
		{Network: "container:other"},
		{ExtraRunArgs: []string{"--pod", "p1"}},
	}
	for _, s := range host {
		if err := s.CloudBrokerRefusal("e"); !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
			t.Errorf("%+v: want host-network refusal, got %v", s, err)
		}
	}
	for _, s := range []*EngineSettings{{}, {Network: "bridge"}, {Network: "lan"}, {Network: "pasta,lan"}} {
		if err := s.CloudBrokerRefusal("e"); !errors.Is(err, ErrEngineNetworkOnCloudNode) {
			t.Errorf("%+v: want engine network refusal, got %v", s, err)
		}
	}
	for _, s := range []*EngineSettings{nil, {Network: "pasta"}, {Network: "slirp4netns"}, {Network: "none"}} {
		if err := s.CloudBrokerRefusal("e"); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
}
