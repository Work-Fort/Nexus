package config

import (
	"os"
	"path/filepath"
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

const linksDoc = `
  links:
    - machines: [head-box, m1]
      links:
        - {name: rear, addresses: [10.0.1.1, 10.0.1.2], rdma_gbps: 42.5, ip_gbps: 30, measured_at: 2026-12-05}
        - {name: front, addresses: [10.0.2.1, m1-front], rails: 2}
`

// cluster.links: the head's link graph, with rails defaulting to 1 and the numbers kept as
// given; what config check refuses in it.
func TestClusterLinksConfig(t *testing.T) {
	c := validCfg(load(t, clusterDoc+linksDoc))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("a valid graph: %v", err)
	}
	cl := c.Policy().Cluster
	if cl.Self != "head-box" || len(cl.Links) != 1 || cl.Links[0].Machines != [2]string{"head-box", "m1"} || len(cl.Links[0].Links) != 2 {
		t.Fatalf("links: %+v", cl.Links)
	}
	rear, front := cl.Links[0].Links[0], cl.Links[0].Links[1]
	if rear.Rails != 1 || *rear.RDMAGbps != 42.5 || *rear.IPGbps != 30 || rear.MeasuredAt != "2026-12-05" || rear.Addresses != [2]string{"10.0.1.1", "10.0.1.2"} {
		t.Errorf("rear: %+v", rear)
	}
	if front.Rails != 2 || front.RDMAGbps != nil || front.IPGbps != nil || front.Addresses[1] != "m1-front" {
		t.Errorf("front: %+v", front)
	}
	if cl := validCfg(load(t, clusterDoc)).Policy().Cluster; len(cl.Links) != 0 {
		t.Errorf("no graph: %+v", cl.Links)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"unknown machine": {"[head-box, m1]", "[head-box, m9]", `"m9" is neither this head`},
		"self link":       {"[head-box, m1]", "[m1, m1]", `a link joins two different machines; "m1" is named twice`},
		"one machine":     {"[head-box, m1]", "[m1]", "machines: two names"},
		"a port":          {"10.0.1.2]", "10.0.1.2:5000]", "without a port"},
		"one address":     {"[10.0.1.1, 10.0.1.2]", "[10.0.1.1]", "addresses: two"},
		"negative":        {"rdma_gbps: 42.5", "rdma_gbps: -1", "0 or more"},
		"negative ip":     {"ip_gbps: 30", "ip_gbps: -0.5", "0 or more"},
		"rails":           {"rails: 2", "rails: 40", "rails: from 1 to 16"},
		"measured_at":     {"2026-12-05", "last tuesday", "measured_at"},
		"no links":        {"      links:\n        - {name: rear, addresses: [10.0.1.1, 10.0.1.2], rdma_gbps: 42.5, ip_gbps: 30, measured_at: 2026-12-05}\n        - {name: front, addresses: [10.0.2.1, m1-front], rails: 2}\n", "      links: []\n", "at least one link"},
		"same name":       {"name: front", "name: rear", `"rear" is used twice`},
		"twice":           {"\n", "\n    - machines: [m1, head-box]\n      links: [{addresses: [a, b]}]\n", "listed twice"},
		"on a member":     {"role: head\n  members: [head, m1]\n  place_builds: true", "role: member", "only a head"},
	} {
		doc := clusterDoc + strings.Replace(linksDoc, c.from, c.to, 1)
		if name == "twice" {
			doc = clusterDoc + linksDoc + "    - machines: [m1, head-box]\n      links: [{addresses: [a, b]}]\n"
		}
		if name == "on a member" {
			doc = strings.Replace(clusterDoc, c.from, c.to, 1) + linksDoc
		}
		err := validCfg(load(t, doc)).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClusterLinksConfig_StableRDMAFieldsAndValidation(t *testing.T) {
	extra := `
  links:
    - machines: [head-box, m1]
      links:
        - name: usb4
          addresses: [10.0.9.1, 10.0.9.2]
          subnet: 10.0.9.0/24
          macs: ["02:00:00:00:00:01", "02:00:00:00:00:02"]
          rdma_pci_addrs: ["0000:c6:00.5", "0000:c6:00.6"]
          rdma_node_guids: ["aaaa:bbbb:cccc:dddd", "1111:2222:3333:4444"]
          health: healthy
          rdma_gbps: 24.8
`
	c := validCfg(load(t, clusterDoc+extra))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("valid RDMA link config: %v", err)
	}
	l := c.Policy().Cluster.Links[0].Links[0]
	if l.Subnet != "10.0.9.0/24" || l.RDMAPCIAddrs[1] != "0000:c6:00.6" || l.RDMANodeGUIDs[0] != "aaaa:bbbb:cccc:dddd" || l.Health != "healthy" {
		t.Fatalf("unexpected parsed ClusterLink: %+v", l)
	}

	badSubnet := clusterDoc + strings.Replace(extra, "10.0.9.0/24", "not-a-cidr", 1)
	if err := validCfg(load(t, badSubnet)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), ".subnet") {
		t.Errorf("expected subnet validation error, got %v", err)
	}

	badHealth := clusterDoc + strings.Replace(extra, "health: healthy", "health: flaky", 1)
	if err := validCfg(load(t, badHealth)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), ".health") {
		t.Errorf("expected health validation error, got %v", err)
	}

	badGUIDs := clusterDoc + strings.Replace(extra, `["aaaa:bbbb:cccc:dddd", "1111:2222:3333:4444"]`, `["aaaa:bbbb:cccc:dddd"]`, 1)
	if err := validCfg(load(t, badGUIDs)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), ".rdma_node_guids") {
		t.Errorf("expected rdma_node_guids validation error, got %v", err)
	}
}

func TestUnifiedPeerRegistryAndDynamicHeadAutoConfig(t *testing.T) {
	doc := `
machine:
  name: n1
tools:
  some_tool:
    argv: [python3]
peers:
  list:
    - {name: n1, url: "http://n1:8377", role: voter}
    - {name: n2, url: "http://n2:8377", role: voter}
    - {name: wit, url: "http://wit:8379", role: witness}
cluster:
  role: auto
  place_builds: true
  consensus:
    enabled: true
`
	c := validCfg(load(t, doc))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("valid unified peer registry with cluster.role auto: %v", err)
	}
	cl := c.Policy().Cluster
	if cl == nil || cl.Role != "auto" || !cl.CanLeadHead() || cl.Head() {
		t.Fatalf("unexpected ClusterSettings: %+v", cl)
	}
	// Witness peers must be excluded from placement Members while voters remain.
	if len(cl.Members) != 2 || cl.Members[0] != "n1" || cl.Members[1] != "n2" {
		t.Fatalf("synthesized Members = %v, want [n1 n2]", cl.Members)
	}
	cp := c.EffectiveConsensusPeers()
	if len(cp) != 3 || cp[2].ID != "wit" || cp[2].Role != "witness" || cp[0].Address != "http://n1:8377" {
		t.Fatalf("EffectiveConsensusPeers = %+v", cp)
	}

	badPeerRole := strings.Replace(doc, "role: witness", "role: observer", 1)
	if err := validCfg(load(t, badPeerRole)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "peers.list[2].role") {
		t.Fatalf("expected peers.list[2].role error, got %v", err)
	}
}

func TestAuthConfigValidation(t *testing.T) {
	polPath := filepath.Join(t.TempDir(), "policy.hujson")
	if err := os.WriteFile(polPath, []byte(`{"acls":[{"action":"allow","src":["*"],"methods":["GET"],"paths":["*"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := `
machine:
  name: auth-box
tools:
  some_tool:
    argv: [python3]
auth:
  oidc:
    enabled: true
    issuer_url: "https://idp.example.com"
    audience: "nexus"
  mtls:
    enabled: true
    ca_file: "/tmp/ca.pem"
    cert_file: "/tmp/cert.pem"
    key_file: "/tmp/key.pem"
  policy_file: "` + polPath + `"
`
	if err := validCfg(load(t, doc)).Validate("config.yaml"); err != nil {
		t.Fatalf("valid auth config: %v", err)
	}
	badOIDC := strings.Replace(doc, `audience: "nexus"`, `audience: ""`, 1)
	if err := validCfg(load(t, badOIDC)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "auth.oidc.audience") {
		t.Fatalf("expected auth.oidc.audience error, got %v", err)
	}
	badMTLS := strings.Replace(doc, `ca_file: "/tmp/ca.pem"`, `ca_file: ""`, 1)
	if err := validCfg(load(t, badMTLS)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "auth.mtls") {
		t.Fatalf("expected auth.mtls error, got %v", err)
	}
}

// cluster.consensus.peers[].raft_id and cluster.consensus.join.
func TestConsensusRaftIDsAndJoin(t *testing.T) {
	doc := `
machine:
  name: n3
tools:
  some_tool:
    argv: [python3]
cluster:
  role: auto
  consensus:
    enabled: true
    role: non_voter
    peers:
      - {id: n1, address: "http://192.0.2.1:8377", raft_id: 1}
      - {id: n2, address: "http://192.0.2.2:8377", raft_id: 2}
      - {id: n3, address: "http://192.0.2.3:8377", role: non_voter, raft_id: 5}
`
	c := validCfg(load(t, doc))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("pinned raft ids: %v", err)
	}
	if cp := c.EffectiveConsensusPeers(); cp[2].RaftID != 5 {
		t.Fatalf("raft_id not loaded: %+v", cp)
	}
	join := strings.Replace(doc, "role: non_voter\n    peers:", "role: non_voter\n    join: true\n    peers:", 1)
	if err := validCfg(load(t, join)).Validate("config.yaml"); err != nil {
		t.Fatalf("join with own raft_id: %v", err)
	}
	if err := validCfg(load(t, strings.Replace(join, ", raft_id: 5}", "}", 1))).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "join needs this node's raft_id") {
		t.Fatalf("join without own raft_id: %v", err)
	}
	dup := strings.Replace(doc, "raft_id: 5", "raft_id: 2", 1)
	if err := validCfg(load(t, dup)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "raft_id 2 is also used") {
		t.Fatalf("duplicate raft_id: %v", err)
	}
}
