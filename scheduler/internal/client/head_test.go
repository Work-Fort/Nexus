package client

import (
	"strings"
	"testing"
)

// With machines.yaml marking a cluster head, a verb that queues a job goes to it unless
// --url, --machine or NEXUS_SCHEDULER__URL names another; other verbs keep the default. Two heads are
// refused.
func TestHeadMachine(t *testing.T) {
	m, err := LoadMachines(writeMachines(t, "default: a\nmachines:\n  - {name: a, url: \"http://a:1\"}\n  - {name: h, url: \"http://h:2\", head: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sel  Selection
		want string
	}{
		{Selection{Submit: true}, "h"},
		{Selection{}, "a"},
		{Selection{Submit: true, MachineArg: "a"}, "a"},
		{Selection{Submit: true, EnvURL: "http://env:3"}, ""},
	} {
		got, err := m.Resolve(c.sel)
		if err != nil || got.Name != c.want {
			t.Errorf("%+v: %v %v, want %s", c.sel, got, err, c.want)
		}
	}
	if _, err := LoadMachines(writeMachines(t, "machines:\n  - {name: a, url: \"http://a:1\", head: true}\n  - {name: h, url: \"http://h:2\", head: true}\n")); err == nil || !strings.Contains(err.Error(), "at most one machine is the cluster head") {
		t.Errorf("two heads: %v", err)
	}
}
