// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// RemoteDevicePeerConfig is one node of remote_device_peers.peers.
type RemoteDevicePeerConfig struct {
	// DNSSAN is the exact single DNS SAN of the node's device-peer certificate.
	DNSSAN string `koanf:"dns_san"`
	// URLs are the node's https:// endpoints (required for every node but this one).
	URLs []string `koanf:"urls"`
	// ServerName overrides the TLS ServerName verified when dialing (e.g. for an IP URL).
	ServerName string `koanf:"server_name"`
	// AllowedSPKISHA256 pins the node's device-peer key: 1 or 2 distinct
	// lowercase hex SHA-256 digests of the leaf certificate's DER
	// SubjectPublicKeyInfo (two only during a controlled key rotation).
	// Bootstrap-only: never persisted or exposed over the API.
	AllowedSPKISHA256 []string `koanf:"allowed_spki_sha256"`
}

// RemoteDevicePeersConfig is the bootstrap-only device-peer mTLS transport.
type RemoteDevicePeersConfig struct {
	Enabled bool `koanf:"enabled"`
	// CAFile verifies inbound device-peer client certificates (and this node's own).
	CAFile string `koanf:"ca_file"`
	// ServerCAFile verifies outbound peer server certificates (default: CAFile).
	ServerCAFile string `koanf:"server_ca_file"`
	CertFile     string `koanf:"cert_file"`
	KeyFile      string `koanf:"key_file"`
	// Peers maps node ID to its device-peer identity and endpoints.
	Peers map[string]RemoteDevicePeerConfig `koanf:"peers"`
}

// DevicePeerSelfID is this node's ID for remote_device_peers: cluster.consensus.node_id,
// else machine.name.
func (c *Config) DevicePeerSelfID() string {
	if c.Cluster != nil && c.Cluster.Consensus != nil {
		if id := strings.TrimSpace(c.Cluster.Consensus.NodeID); id != "" {
			return id
		}
	}
	return strings.TrimSpace(c.Machine.Name)
}

// RemoteDevicePeersEnabled reports whether the device-peer transport is on.
func (c *Config) RemoteDevicePeersEnabled() bool {
	return c != nil && c.RemoteDevicePeers != nil && c.RemoteDevicePeers.Enabled
}

// EffectiveServerCAFile is server_ca_file, defaulting to ca_file.
func (r *RemoteDevicePeersConfig) EffectiveServerCAFile() string {
	if f := strings.TrimSpace(r.ServerCAFile); f != "" {
		return f
	}
	return strings.TrimSpace(r.CAFile)
}

// SANToNode returns the normalized dns_san -> node ID map.
func (r *RemoteDevicePeersConfig) SANToNode() map[string]string {
	out := make(map[string]string, len(r.Peers))
	for id, p := range r.Peers {
		out[auth.NormalizeDNSName(p.DNSSAN)] = strings.TrimSpace(id)
	}
	return out
}

// NodeToSPKIs returns the node ID -> allowed SPKI SHA-256 pins map.
func (r *RemoteDevicePeersConfig) NodeToSPKIs() map[string][]string {
	out := make(map[string][]string, len(r.Peers))
	for id, p := range r.Peers {
		out[strings.TrimSpace(id)] = append([]string(nil), p.AllowedSPKISHA256...)
	}
	return out
}

// validateRemoteDevicePeers checks remote_device_peers fail-closed: a disabled
// section must be empty; an enabled one needs mTLS, its own credentials (never
// another credential's files), this node in the table, and a strict one-to-one
// exact dns_san -> node map with https:// URLs for every other node.
func (c *Config) validateRemoteDevicePeers() error {
	r := c.RemoteDevicePeers
	if r == nil {
		return nil
	}
	if !r.Enabled {
		if strings.TrimSpace(r.CAFile) != "" || strings.TrimSpace(r.ServerCAFile) != "" || strings.TrimSpace(r.CertFile) != "" || strings.TrimSpace(r.KeyFile) != "" || len(r.Peers) > 0 {
			return errors.New("config: remote_device_peers is not enabled but has ca_file, server_ca_file, cert_file, key_file or peers set: enable it or remove the section")
		}
		return nil
	}
	if strings.TrimSpace(r.CAFile) == "" || strings.TrimSpace(r.CertFile) == "" || strings.TrimSpace(r.KeyFile) == "" {
		return errors.New("config: remote_device_peers requires ca_file, cert_file and key_file when enabled")
	}
	if c.Auth == nil || c.Auth.MTLS == nil || !c.Auth.MTLS.Enabled {
		return errors.New("config: remote_device_peers requires auth.mtls.enabled (an mTLS listener)")
	}
	m := c.Auth.MTLS
	for _, other := range []struct{ name, path string }{
		{"auth.mtls.cert_file", m.CertFile},
		{"auth.mtls.key_file", m.KeyFile},
	} {
		if auth.SameFile(r.CertFile, other.path) || auth.SameFile(r.KeyFile, other.path) {
			return fmt.Errorf("config: remote_device_peers cert_file/key_file must be dedicated credentials, not %s", other.name)
		}
	}
	self := c.DevicePeerSelfID()
	if self == "" {
		return errors.New("config: remote_device_peers requires this node's ID (cluster.consensus.node_id or machine.name)")
	}
	if _, ok := r.Peers[self]; !ok {
		return fmt.Errorf("config: remote_device_peers.peers must include this node %q with its dns_san", self)
	}
	ids := make([]string, 0, len(r.Peers))
	for id := range r.Peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	seen := map[string]string{}
	pinOwner := map[string]string{}
	for _, id := range ids {
		p := r.Peers[id]
		if id == "" || strings.TrimSpace(id) != id {
			return fmt.Errorf("config: remote_device_peers.peers key %q must be a non-empty trimmed node ID", id)
		}
		if !auth.ValidDevicePeerDNSName(p.DNSSAN) || strings.TrimSpace(p.DNSSAN) != p.DNSSAN {
			return fmt.Errorf("config: remote_device_peers.peers.%s.dns_san %q must be an exact DNS name (no wildcard, space, slash or port)", id, p.DNSSAN)
		}
		if auth.MatchesSANSuffix(p.DNSSAN, m.SANSuffix) {
			return fmt.Errorf("config: remote_device_peers.peers.%s.dns_san %q must not match auth.mtls.san_suffix", id, p.DNSSAN)
		}
		san := auth.NormalizeDNSName(p.DNSSAN)
		if prev, dup := seen[san]; dup {
			return fmt.Errorf("config: remote_device_peers.peers: dns_san %q is mapped to both %q and %q", san, prev, id)
		}
		seen[san] = id
		if n := len(p.AllowedSPKISHA256); n < 1 || n > 2 {
			return fmt.Errorf("config: remote_device_peers.peers.%s.allowed_spki_sha256 must list 1 or 2 SPKI SHA-256 pins, has %d", id, n)
		}
		for _, pin := range p.AllowedSPKISHA256 {
			if !auth.ValidSPKIPin(pin) {
				return fmt.Errorf("config: remote_device_peers.peers.%s.allowed_spki_sha256: %q must be exactly 64 lowercase hex characters (no prefix, colons or spaces)", id, pin)
			}
			if prev, dup := pinOwner[pin]; dup {
				if prev == id {
					return fmt.Errorf("config: remote_device_peers.peers.%s.allowed_spki_sha256 lists pin %s twice", id, pin)
				}
				return fmt.Errorf("config: remote_device_peers.peers: SPKI pin %s is shared by %q and %q", pin, prev, id)
			}
			pinOwner[pin] = id
		}
		if sn := strings.TrimSpace(p.ServerName); sn != "" && !auth.ValidDevicePeerDNSName(sn) {
			return fmt.Errorf("config: remote_device_peers.peers.%s.server_name %q must be a DNS name", id, p.ServerName)
		}
		if id == self {
			continue
		}
		if len(p.URLs) == 0 {
			return fmt.Errorf("config: remote_device_peers.peers.%s.urls must list at least one https:// URL", id)
		}
		for _, raw := range p.URLs {
			if !validDevicePeerURL(raw) {
				return fmt.Errorf("config: remote_device_peers.peers.%s.urls: %q must be an https:// URL with a host and no credentials, query or fragment", id, raw)
			}
		}
	}
	return nil
}

func validDevicePeerURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery && (u.Path == "" || u.Path == "/")
}
