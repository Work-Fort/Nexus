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
