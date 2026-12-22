// SPDX-License-Identifier: Apache-2.0

package domain

import "testing"

func TestEngineJoinsOtherNetNS(t *testing.T) {
	cases := []struct {
		name string
		e    EngineSettings
		want bool
	}{
		{"own network", EngineSettings{Network: "llm"}, false},
		{"none", EngineSettings{}, false},
		{"ns mode", EngineSettings{Network: "ns:/proc/1/ns/net"}, true},
		{"container mode", EngineSettings{Network: "Container:other"}, true},
		{"comma list", EngineSettings{Network: "llm,ns:/run/netns/x"}, true},
		{"arg split", EngineSettings{ExtraRunArgs: []string{"--network", "container:infra"}}, true},
		{"arg eq", EngineSettings{ExtraRunArgs: []string{"--net=ns:/proc/1/ns/net"}}, true},
		{"pod", EngineSettings{ExtraRunArgs: []string{"--pod", "p1"}}, true},
		{"pod id file", EngineSettings{ExtraRunArgs: []string{"--pod-id-file", "/run/p.id"}}, true},
		{"pod id file eq", EngineSettings{ExtraRunArgs: []string{"--pod-id-file=/run/p.id"}}, true},
		{"pod eq", EngineSettings{ExtraRunArgs: []string{"--pod=p1"}}, true},
		{"named arg", EngineSettings{ExtraRunArgs: []string{"--network", "llm"}}, false},
	}
	for _, c := range cases {
		if got := c.e.JoinsOtherNetNS(); got != c.want {
			t.Errorf("%s: JoinsOtherNetNS = %v, want %v", c.name, got, c.want)
		}
	}
	var nilE *EngineSettings
	if nilE.JoinsOtherNetNS() {
		t.Error("nil engine joins nothing")
	}
}
