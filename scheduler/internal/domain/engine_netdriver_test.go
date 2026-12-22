// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"reflect"
	"testing"
)

func TestEngineNetworkNames(t *testing.T) {
	cases := []struct {
		name string
		e    *EngineSettings
		want []string
	}{
		{"nil", nil, nil},
		{"empty", &EngineSettings{}, nil},
		{"builtin modes", &EngineSettings{Network: "HOST", ExtraRunArgs: []string{"--network=none", "--net", "bridge", "--network", "container:abc", "--network=ns:/run/netns/x", "--network=slirp4netns", "--network=pasta", "--network=private"}}, nil},
		{"named network field", &EngineSettings{Network: "lan"}, []string{"lan"}},
		{"extra args forms", &EngineSettings{Network: "lan", ExtraRunArgs: []string{"--network", "l3", "--network=lan", "--net=other:ip=10.0.0.5", "--net", "x,y", "-e", "--network"}}, []string{"lan", "l3", "other", "x", "y"}},
		{"unrelated args", &EngineSettings{ExtraRunArgs: []string{"--network-alias", "foo", "--env", "NET=1"}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.e.NetworkNames(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
