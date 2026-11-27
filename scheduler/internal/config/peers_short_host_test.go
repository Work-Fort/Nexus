package config

import (
	"strings"
	"testing"
)

// A peer url whose host has no dot is a warning, not an error: the resolver's search list may
// expand it to another machine's address. Addresses and localhost are not warned about.
func TestPeerShortHostWarnings(t *testing.T) {
	for _, u := range []string{"box-1", "periph"} {
		if host, short := ShortHost("http://" + u + ":8377"); !short || host != u {
			t.Errorf("%q: short %v host %q", u, short, host)
		}
	}
	for _, u := range []string{"periph.example.internal", "100.64.0.1", "[fd00::2]", "localhost", "127.0.0.1"} {
		if _, short := ShortHost("http://" + u + ":8377"); short {
			t.Errorf("%q is not a short name", u)
		}
	}
	c := load(t, "listen: 127.0.0.1:8377\npeers:\n  list:\n    - {name: periph, url: \"http://periph:8377\"}\n    - {name: head, url: \"http://head.example.internal:8377\"}\n")
	w := c.PeerWarnings()
	if len(w) != 1 || !strings.Contains(w[0], "periph") || !strings.Contains(w[0], "fully qualified") {
		t.Fatalf("warnings %v", w)
	}
	if err := validCfg(c).validatePeers(); err != nil {
		t.Errorf("a short peer name is only a warning, not an error: %v", err)
	}
	if w := load(t, "listen: 127.0.0.1:8377\npeers:\n  list:\n    - {name: head, url: \"http://head.example.internal:8377\"}\n").PeerWarnings(); len(w) != 0 {
		t.Errorf("a fully qualified name: warnings %v", w)
	}
	// accept_workers_from takes addresses and fully qualified names, so a short name is refused.
	bad := validCfg(load(t, "listen: 127.0.0.1:8377\n"))
	bad.Peers.AcceptWorkersFrom = []string{"box-1"}
	if err := bad.validatePeers(); err == nil {
		t.Error("accept_workers_from takes an address, not a short name")
	}
}

// A link that is a host name without a dot is a warning too: the data path would go through the
// resolver's search list. An address, a name with a domain and no link are not warned about.
func TestPeerShortLinkWarning(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\npeers:\n  list:\n    - {name: a, url: \"http://a.example.internal:8377\", link: periph}\n    - {name: b, url: \"http://b.example.internal:8377\", link: 10.0.0.2}\n    - {name: c, url: \"http://c.example.internal:8377\", link: periph.example.internal}\n    - {name: d, url: \"http://d.example.internal:8377\", link: \"fd00::2\"}\n    - {name: e, url: \"http://e.example.internal:8377\"}\n")
	w := c.PeerWarnings()
	if len(w) != 1 || !strings.Contains(w[0], "peers.list a: link \"periph\"") || !strings.Contains(w[0], "IP address") {
		t.Fatalf("warnings %v", w)
	}
	if err := validCfg(c).validatePeers(); err != nil {
		t.Errorf("a short link name is only a warning: %v", err)
	}
}

// accept_workers_from takes a fully qualified name, and a short name is refused at load with
// a message that says what to use.
func TestAcceptWorkersFromNames(t *testing.T) {
	c := validCfg(load(t, "listen: 127.0.0.1:8377\n"))
	c.Peers.AcceptWorkersFrom = []string{"10.0.0.1", "head.example.internal"}
	if err := c.validatePeers(); err != nil {
		t.Errorf("an address and a fully qualified name: %v", err)
	}
	c.Peers.AcceptWorkersFrom = []string{"head"}
	if err := c.validatePeers(); err == nil || !strings.Contains(err.Error(), "fully qualified") {
		t.Errorf("a short name: %v", err)
	}
	c.Peers.AcceptWorkersFrom = []string{"head.example.internal"}
	c.Peers.List = []PeerConfig{{Name: "p", URL: "http://p.example.internal:8377", Link: "link.example.internal"}}
	if err := c.validatePeers(); err != nil {
		t.Errorf("a fully qualified link: %v", err)
	}
	if n := c.NamedHosts(); len(n) != 3 {
		t.Errorf("names to show in config check: %v", n)
	}
}
