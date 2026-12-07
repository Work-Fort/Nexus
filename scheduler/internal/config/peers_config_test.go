package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The peers block loads from YAML, trims a trailing slash and refuses a bad name, a bad
// address and a name listed twice.
func TestPeersBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "listen: 127.0.0.1:8377\npeers:\n  allow_write: true\n  list:\n    - {name: periph, url: \"http://periph:8377/\"}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Peers.AllowWrite || len(c.Peers.List) != 1 || c.Peers.List[0].Name != "periph" {
		t.Fatalf("loaded %+v", c.Peers)
	}
	if err := c.validatePeers(); err != nil || c.Peers.List[0].URL != "http://periph:8377" {
		t.Fatalf("validate: %v %+v", err, c.Peers.List)
	}
	for _, bad := range []struct {
		name, url, want string
	}{
		{"Bad", "http://x:1", "lowercase"},
		{"p", "ftp://x", "http://host:port"},
		{"p", "http://x y", "http://host:port"},
	} {
		c.Peers.List = []PeerConfig{{Name: bad.name, URL: bad.url}}
		err := c.validatePeers()
		if bad.want == "" {
			continue
		}
		if err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	c.Peers.List = []PeerConfig{{Name: "a", URL: "http://x:1"}, {Name: "a", URL: "http://y:1"}}
	if err := c.validatePeers(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate: %v", err)
	}
}

// The lease settings and the worker engines: the accepted addresses are addresses, the
// timing has bounds, a worker's peer is a peer with a link, and a worker engine without a
// list of addresses is refused.
func TestWorkerConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := `listen: 127.0.0.1:8377
peers:
  accept_workers_from: [100.64.0.1, 127.0.0.1]
  lease: {ttl_s: 90, heartbeat_s: 20}
  list:
    - {name: periph, url: "http://periph:8377", link: 10.0.0.2}
engines:
  llama_rpc:
    unit: u1
    image_name: localhost/x
    models_root_host: /m
    publish: ["127.0.0.1:8080:8080"]
    worker: {peer: periph, engine: rpc-worker, port: 50052}
  rpc_worker:
    role: worker
    unit: u2
    image_name: localhost/x
    models_root_host: /m
    container_port: 50052
    publish: ["0.0.0.0:50052:50052"]
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Peers.Lease.TTL().Seconds() != 90 || c.Peers.Lease.Heartbeat().Seconds() != 20 || c.Peers.Lease.GrantWait().Hours() != 6 || c.Peers.Lease.RetryWindow().Minutes() != 10 {
		t.Fatalf("lease %+v", c.Peers.Lease)
	}
	if w := c.Engines["llama_rpc"].Settings().Worker; w == nil || w.Peer != "periph" || w.FlagName() != "--rpc" {
		t.Fatalf("worker %+v", w)
	}
	rw := c.Engines["rpc_worker"].Settings()
	if !rw.IsWorker() || rw.HealthPath != "" || rw.WorkerPort() != 50052 {
		t.Fatalf("worker engine %+v", rw)
	}
	if err := c.validatePeers(); err != nil {
		t.Fatal(err)
	}
	bad := func(edit func(), want string) {
		t.Helper()
		d, _ := Load(path)
		*c = *d
		edit()
		if err := c.validatePeers(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	bad(func() { c.Peers.AcceptWorkersFrom = []string{"10.0.0.0/24"} }, "not an IP address")
	bad(func() { c.Peers.AcceptWorkersFrom = []string{"not a host"} }, "not an IP address or a host name")
	bad(func() { c.Peers.AcceptWorkersFrom = nil }, "accept_workers_from")
	bad(func() { c.Peers.Lease.TTLS = 5 }, "ttl_s")
	bad(func() { c.Peers.Lease.HeartbeatS = 80 }, "heartbeat_s")
	bad(func() { c.Peers.List[0].Link = "" }, "no link")
	bad(func() { c.Peers.List[0].Link = "10.0.0.2:50052" }, "without a port")
	bad(func() { c.Engines["llama_rpc"].Worker.Peer = "gone" }, "not a machine of peers.list")
}

// accept_workers_from takes addresses and host names, short or full.
func TestAcceptWorkersFromNames(t *testing.T) {
	c := validCfg(load(t, "listen: 127.0.0.1:8377\n"))
	c.Peers.AcceptWorkersFrom = []string{"10.0.0.1", "head", "head.example.internal"}
	if err := c.validatePeers(); err != nil {
		t.Errorf("addresses and host names: %v", err)
	}
}
