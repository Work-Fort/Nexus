// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"log/slog"
	"sort"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

// devicePeerAuthConfig is the inbound device-peer identity map from
// remote_device_peers (disabled when the section is off).
func devicePeerAuthConfig(cfg *config.Config) (auth.DevicePeerConfig, error) {
	if !cfg.RemoteDevicePeersEnabled() {
		return auth.DevicePeerConfig{}, nil
	}
	r := cfg.RemoteDevicePeers
	roots, err := auth.LoadCAPool(config.Expand(r.CAFile))
	if err != nil {
		return auth.DevicePeerConfig{}, fmt.Errorf("remote_device_peers.ca_file: %w", err)
	}
	var suffix string
	if cfg.Auth != nil && cfg.Auth.MTLS != nil {
		suffix = cfg.Auth.MTLS.SANSuffix
	}
	return auth.DevicePeerConfig{Enabled: true, Roots: roots, SANToNode: r.SANToNode(), SANSuffix: suffix, NodeToSPKIs: r.NodeToSPKIs()}, nil
}

// initDevicePeers builds the dedicated outbound device-peer endpoint pool and
// mTLS transport, validating this node's own device-peer certificate (issuer,
// exact single DNS SAN, key separation). Both are nil when disabled.
func initDevicePeers(cfg *config.Config, reserved []string, log *slog.Logger) (*transport.EndpointPool, *auth.DevicePeerTransport, error) {
	if !cfg.RemoteDevicePeersEnabled() {
		return nil, nil, nil
	}
	r := cfg.RemoteDevicePeers
	certFile, keyFile := config.Expand(r.CertFile), config.Expand(r.KeyFile)
	forbidden := make([]string, 0, len(reserved)+2)
	for _, f := range reserved {
		forbidden = append(forbidden, config.Expand(f))
	}
	if cfg.Auth != nil && cfg.Auth.MTLS != nil {
		forbidden = append(forbidden, config.Expand(cfg.Auth.MTLS.CertFile), config.Expand(cfg.Auth.MTLS.KeyFile))
	}
	for _, f := range forbidden {
		if auth.SameFile(f, certFile) || auth.SameFile(f, keyFile) {
			return nil, nil, fmt.Errorf("remote_device_peers: cert_file/key_file must be dedicated credentials, not %s", f)
		}
	}
	clientRoots, err := auth.LoadCAPool(config.Expand(r.CAFile))
	if err != nil {
		return nil, nil, fmt.Errorf("remote_device_peers.ca_file: %w", err)
	}
	serverRoots, err := auth.LoadCAPool(config.Expand(r.EffectiveServerCAFile()))
	if err != nil {
		return nil, nil, fmt.Errorf("remote_device_peers.server_ca_file: %w", err)
	}
	self := cfg.DevicePeerSelfID()
	id, err := auth.NewDevicePeerIdentity(auth.DevicePeerIdentityConfig{
		CertFile:           certFile,
		KeyFile:            keyFile,
		Roots:              clientRoots,
		DNSSAN:             r.Peers[self].DNSSAN,
		AllowedSPKISHA256:  append([]string(nil), r.Peers[self].AllowedSPKISHA256...),
		ForbiddenCertFiles: forbidden,
	})
	if err != nil {
		return nil, nil, err
	}
	endpoints := map[string][]string{}
	var eps []auth.DevicePeerEndpoint
	ids := make([]string, 0, len(r.Peers))
	for nodeID := range r.Peers {
		ids = append(ids, nodeID)
	}
	sort.Strings(ids)
	for _, nodeID := range ids {
		if nodeID == self {
			continue
		}
		p := r.Peers[nodeID]
		endpoints[nodeID] = append([]string(nil), p.URLs...)
		for _, u := range p.URLs {
			eps = append(eps, auth.DevicePeerEndpoint{URL: u, ServerName: p.ServerName})
		}
	}
	rt, err := auth.NewDevicePeerTransport(id, serverRoots, eps)
	if err != nil {
		return nil, nil, fmt.Errorf("remote_device_peers: %w", err)
	}
	if log != nil {
		log.Info("remote_device_peers enabled", "self", self, "peers", len(endpoints))
	}
	return transport.NewEndpointPool(endpoints), rt, nil
}
