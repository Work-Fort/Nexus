// SPDX-License-Identifier: Apache-2.0
package config

import (
	"strings"
	"testing"
)

var (
	pinA  = strings.Repeat("a", 64)
	pinB  = strings.Repeat("b", 64)
	pinB2 = strings.Repeat("0123456789abcdef", 4)
)

func validDevicePeerTestConfig() *Config {
	c := &Config{
		Auth: &AuthConfig{MTLS: &AuthMTLSConfig{
			Enabled:   true,
			CAFile:    "/x/ca.crt",
			CertFile:  "/x/server.crt",
			KeyFile:   "/x/server.key",
			SANSuffix: "agents.example.net",
		}},
		RemoteDevicePeers: &RemoteDevicePeersConfig{
			Enabled:  true,
			CAFile:   "/x/peer-ca.crt",
			CertFile: "/x/peer.crt",
			KeyFile:  "/x/peer.key",
			Peers: map[string]RemoteDevicePeerConfig{
				"node-a": {DNSSAN: "nexus-peer-node-a.example.net", AllowedSPKISHA256: []string{pinA}},
				"node-b": {DNSSAN: "nexus-peer-node-b.example.net", URLs: []string{"https://node-b.example.net:8443"}, AllowedSPKISHA256: []string{pinB}},
			},
		},
	}
	c.Machine.Name = "node-a"
	return c
}

func TestValidateRemoteDevicePeers(t *testing.T) {
	setPeer := func(c *Config, id string, f func(*RemoteDevicePeerConfig)) {
		p := c.RemoteDevicePeers.Peers[id]
		f(&p)
		c.RemoteDevicePeers.Peers[id] = p
	}
	san := func(v string) func(*Config) {
		return func(c *Config) { setPeer(c, "node-b", func(p *RemoteDevicePeerConfig) { p.DNSSAN = v }) }
	}
	urls := func(v ...string) func(*Config) {
		return func(c *Config) { setPeer(c, "node-b", func(p *RemoteDevicePeerConfig) { p.URLs = v }) }
	}
	pins := func(id string, v ...string) func(*Config) {
		return func(c *Config) { setPeer(c, id, func(p *RemoteDevicePeerConfig) { p.AllowedSPKISHA256 = v }) }
	}
	consensus := func(id string) func(*Config) {
		return func(c *Config) { c.Cluster = &ClusterConfig{Consensus: &ConsensusConfig{NodeID: id}} }
	}

	const (
		disabled  = "is not enabled but has"
		required  = "requires ca_file, cert_file and key_file"
		needMTLS  = "requires auth.mtls.enabled"
		dedicated = "must be dedicated credentials"
		selfEntry = "must include this node"
		exactName = "must be an exact DNS name"
		badURL    = "must be an https:// URL"
		pinCount  = "must list 1 or 2 SPKI SHA-256 pins"
		pinFormat = "must be exactly 64 lowercase hex characters"
	)

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string // empty: must pass
	}{
		{name: "valid base"},
		{name: "nil section", mutate: func(c *Config) { c.RemoteDevicePeers = nil }},
		{name: "disabled empty", mutate: func(c *Config) { c.RemoteDevicePeers = &RemoteDevicePeersConfig{} }},
		{name: "disabled with ca_file", mutate: func(c *Config) {
			c.RemoteDevicePeers = &RemoteDevicePeersConfig{CAFile: "/x/peer-ca.crt"}
		}, wantErr: disabled},
		{name: "disabled with peers", mutate: func(c *Config) {
			c.RemoteDevicePeers = &RemoteDevicePeersConfig{Peers: c.RemoteDevicePeers.Peers}
		}, wantErr: disabled},

		{name: "no ca_file", mutate: func(c *Config) { c.RemoteDevicePeers.CAFile = "" }, wantErr: required},
		{name: "no cert_file", mutate: func(c *Config) { c.RemoteDevicePeers.CertFile = "" }, wantErr: required},
		{name: "no key_file", mutate: func(c *Config) { c.RemoteDevicePeers.KeyFile = "" }, wantErr: required},

		{name: "no auth", mutate: func(c *Config) { c.Auth = nil }, wantErr: needMTLS},
		{name: "no auth.mtls", mutate: func(c *Config) { c.Auth.MTLS = nil }, wantErr: needMTLS},
		{name: "auth.mtls disabled", mutate: func(c *Config) { c.Auth.MTLS.Enabled = false }, wantErr: needMTLS},

		{name: "cert_file reused", mutate: func(c *Config) { c.RemoteDevicePeers.CertFile = c.Auth.MTLS.CertFile }, wantErr: dedicated},
		{name: "cert_file reused via unclean path", mutate: func(c *Config) { c.RemoteDevicePeers.CertFile = "/x/../x/server.crt" }, wantErr: dedicated},
		{name: "key_file reused", mutate: func(c *Config) { c.RemoteDevicePeers.KeyFile = c.Auth.MTLS.KeyFile }, wantErr: dedicated},

		{name: "missing self from machine.name", mutate: func(c *Config) { c.Machine.Name = "node-c" }, wantErr: selfEntry},
		{name: "consensus node_id missing despite machine.name present", mutate: consensus("node-c"), wantErr: selfEntry},
		{name: "consensus node_id overrides unknown machine.name", mutate: func(c *Config) {
			c.Machine.Name = "node-c"
			consensus("node-a")(c)
		}},

		{name: "duplicate dns_san differing in case", mutate: san("NEXUS-PEER-NODE-A.Example.Net"), wantErr: "is mapped to both"},
		{name: "wildcard dns_san", mutate: san("*.example.net"), wantErr: exactName},
		{name: "dns_san with port", mutate: san("nexus-peer-node-b.example.net:8443"), wantErr: exactName},
		{name: "dns_san with space", mutate: san("nexus peer.example.net"), wantErr: exactName},
		{name: "empty dns_san", mutate: san(""), wantErr: exactName},
		{name: "dns_san under san_suffix", mutate: san("node-b.agents.example.net"), wantErr: "must not match auth.mtls.san_suffix"},

		{name: "non-self peer without urls", mutate: urls(), wantErr: "must list at least one https:// URL"},
		{name: "http url", mutate: urls("http://node-b.example.net:8443"), wantErr: badURL},
		{name: "url with user info", mutate: urls("https://user@node-b.example.net:8443"), wantErr: badURL},
		{name: "url with query", mutate: urls("https://node-b.example.net:8443?a=b"), wantErr: badURL},
		{name: "two distinct pins (rotation overlap)", mutate: pins("node-b", pinB, pinB2)},
		{name: "self without pins", mutate: pins("node-a"), wantErr: pinCount},
		{name: "self with empty pin list", mutate: pins("node-a", []string{}...), wantErr: pinCount},
		{name: "peer without pins (no CA-only fallback)", mutate: pins("node-b"), wantErr: pinCount},
		{name: "three pins", mutate: pins("node-b", pinB, pinB2, strings.Repeat("c", 64)), wantErr: pinCount},
		{name: "uppercase pin", mutate: pins("node-b", strings.ToUpper(pinB2)), wantErr: pinFormat},
		{name: "sha256: prefix", mutate: pins("node-b", "sha256:"+pinB2[7:]), wantErr: pinFormat},
		{name: "colon separated pin", mutate: pins("node-b", "ab:"+pinB2[3:]), wantErr: pinFormat},
		{name: "pin with whitespace", mutate: pins("node-b", " "+pinB2[1:]), wantErr: pinFormat},
		{name: "pin with trailing whitespace", mutate: pins("node-b", pinB2+" "), wantErr: pinFormat},
		{name: "short pin", mutate: pins("node-b", pinB2[:63]), wantErr: pinFormat},
		{name: "non-hex pin", mutate: pins("node-b", strings.Repeat("g", 64)), wantErr: pinFormat},
		{name: "duplicate pin within peer", mutate: pins("node-b", pinB, pinB), wantErr: "twice"},
		{name: "pin shared across peers", mutate: pins("node-b", pinA), wantErr: "is shared by"},
		{name: "pin shared across peers in rotation slot", mutate: pins("node-b", pinB, pinA), wantErr: "is shared by"},
		{name: "self without urls", mutate: func(c *Config) {
			setPeer(c, "node-a", func(p *RemoteDevicePeerConfig) { p.URLs = nil })
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := validDevicePeerTestConfig()
			if tc.mutate != nil {
				tc.mutate(c)
			}
			err := c.validateRemoteDevicePeers()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}
