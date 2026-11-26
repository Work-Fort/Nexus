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
	// accept_workers_from takes addresses only, so a short name is refused, not warned about.
	bad := validCfg(load(t, "listen: 127.0.0.1:8377\n"))
	bad.Peers.AcceptWorkersFrom = []string{"box-1"}
	if err := bad.validatePeers(); err == nil {
		t.Error("accept_workers_from takes an address, not a short name")
	}
}
