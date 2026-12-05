package config

import (
	"strings"
	"testing"
	"time"
)

const clusterDoc = `
machine:
  name: head-box
tools:
  some_tool:
    argv: [python3]
peers:
  accept_workers_from: [127.0.0.1]
  list:
    - {name: head, url: "http://head:8377"}
    - {name: m1, url: "http://m1:8377"}
cluster:
  role: head
  members: [head, m1]
  place_builds: true
`

// The cluster block: its defaults, and what config check refuses in it.
func TestClusterConfig(t *testing.T) {
	c := validCfg(load(t, clusterDoc))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("a valid head: %v", err)
	}
	cl := c.Policy().Cluster
	if cl == nil || !cl.Head() || cl.Poll != 5*time.Second || cl.AgedAfter != 10*time.Minute || len(cl.Members) != 2 || !cl.PlaceBuilds || cl.DrainMax != 120*time.Minute || cl.PreemptBuilds {
		t.Errorf("cluster: %+v", cl)
	}
	if p := validCfg(load(t, "tools:\n  some_tool:\n    argv: [python3]\n")).Policy(); p.Cluster != nil {
		t.Error("a cluster without the block")
	}
	if cl := validCfg(load(t, strings.Replace(clusterDoc, "place_builds: true", "aged_min: 0", 1))).Policy().Cluster; cl.AgedAfter != 0 {
		t.Errorf("aged_min 0 is never: %v", cl.AgedAfter)
	}
	cj := validCfg(load(t, strings.Replace(strings.Replace(clusterDoc, "place_builds: true", "drain_max_min: 30\n  preempt_builds: true", 1),
		`url: "http://m1:8377"}`, `url: "http://m1:8377", worker_port: 50052}`, 1)))
	if err := cj.Validate("config.yaml"); err != nil {
		t.Fatalf("a head with cluster-job settings: %v", err)
	}
	if cl := cj.Policy().Cluster; cl.DrainMax != 30*time.Minute || !cl.PreemptBuilds {
		t.Errorf("cluster-job settings: %+v", cl)
	}
	if cj.Peers.List[1].WorkerPort != 50052 {
		t.Errorf("worker_port: %+v", cj.Peers.List[1])
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"drain":                 {"place_builds: true", "drain_max_min: 20000", "cluster.drain_max_min"},
		"member drain":          {"role: head\n  members: [head, m1]\n  place_builds: true", "role: member\n  preempt_builds: true", "only a head runs cluster jobs"},
		"worker port":           {`url: "http://m1:8377"}`, `url: "http://m1:8377", worker_port: 70000}`, "worker_port"},
		"role":                  {"role: head", "role: boss", "cluster.role"},
		"poll":                  {"place_builds: true", "poll_s: 900", "cluster.poll_s"},
		"aged":                  {"place_builds: true", "aged_min: 2000", "cluster.aged_min"},
		"member aged":           {"role: head\n  members: [head, m1]\n  place_builds: true", "role: member\n  aged_min: 5", "cluster.aged_min: only a head"},
		"no members":            {"members: [head, m1]", "members: []", "names at least one member"},
		"unknown member":        {"members: [head, m1]", "members: [head, m2]", `"m2" is not a name of peers.list`},
		"twice":                 {"members: [head, m1]", "members: [m1, m1]", "listed twice"},
		"member with members":   {"role: head", "role: member", "only a head names members"},
		"member places builds":  {"role: head\n  members: [head, m1]", "role: member", "only a head places jobs"},
		"member without accept": {"role: head\n  members: [head, m1]\n  place_builds: true", "role: member", "accept_workers_from, and it is empty"},
	} {
		doc := strings.Replace(clusterDoc, c.from, c.to, 1)
		if name == "member without accept" {
			doc = strings.Replace(doc, "  accept_workers_from: [127.0.0.1]\n", "", 1)
		}
		err := validCfg(load(t, doc)).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
