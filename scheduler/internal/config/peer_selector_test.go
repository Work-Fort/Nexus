package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const selectorConfig = `listen: 127.0.0.1:8377
peers:
  accept_workers_from: [127.0.0.1]
  list:
    - {name: periph, url: "http://periph.example.internal:8377", link: 10.0.0.2, labels: {role: peripheral}}
    - {name: spare, url: "http://spare.example.internal:8377", labels: {role: peripheral}}
engines:
  llama_rpc:
    unit: u1
    image_name: localhost/x
    models_root_host: /m
    publish: ["127.0.0.1:8080:8080"]
    worker: {peer_selector: "role=peripheral", engine: rpc-worker, port: 50052}
`

func loadSel(t *testing.T, body string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A worker names its machine by a selector; peers.list entries have labels.
func TestWorkerPeerSelectorConfig(t *testing.T) {
	c := loadSel(t, selectorConfig)
	if w := c.Engines["llama_rpc"].Settings().Worker; w == nil || w.Peer != "" || w.PeerSelector != "role=peripheral" {
		t.Fatalf("worker %+v", w)
	}
	if c.Peers.List[0].Labels["role"] != "peripheral" {
		t.Fatalf("labels %v", c.Peers.List)
	}
	if err := c.validatePeers(); err != nil {
		t.Fatal(err)
	}
	if w := c.PeerWarnings(); len(w) != 0 {
		t.Errorf("a selector that matches a peer with a link: %v", w)
	}
	bad := func(edit func(*Config), want string) {
		t.Helper()
		c := loadSel(t, selectorConfig)
		edit(c)
		if err := c.validatePeers(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	bad(func(c *Config) { c.Engines["llama_rpc"].Worker.PeerSelector = "role in (" }, "worker.peer_selector")
	bad(func(c *Config) { c.Engines["llama_rpc"].Worker.Peer = "periph" }, "give one")
	bad(func(c *Config) { c.Peers.List[0].Labels = map[string]string{"role": "has space"} }, "peers.list[0].labels")
}

// A selector that no peer with a link matches (by peers.list's labels) is a warning.
func TestWorkerPeerSelectorWarning(t *testing.T) {
	c := loadSel(t, selectorConfig)
	c.Engines["llama_rpc"].Worker.PeerSelector = "role=head"
	w := c.PeerWarnings()
	if len(w) != 1 || !strings.Contains(w[0], "engines.llama_rpc") || !strings.Contains(w[0], `"role=head"`) || !strings.Contains(w[0], "worker_no_peer") {
		t.Fatalf("warnings %v", w)
	}
	// spare has the label but no link: it is not a candidate
	c.Engines["llama_rpc"].Worker.PeerSelector = "role=peripheral"
	c.Peers.List[0].Link = ""
	if w := c.PeerWarnings(); len(w) != 1 {
		t.Errorf("only a peer without a link matches: %v", w)
	}
}
