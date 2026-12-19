// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"slices"
)

type contextKey struct{}

// Principal describes an authenticated caller (mTLS peer certificate, OIDC JWT, or local loopback).
type Principal struct {
	Subject    string         `json:"subject"`
	Email      string         `json:"email,omitempty"`
	Groups     []string       `json:"groups,omitempty"`
	AuthMethod string         `json:"auth_method"` // "mtls", "oidc", "loopback"
	PeerID     string         `json:"peer_id,omitempty"`
	Claims     map[string]any `json:"claims,omitempty"`
}

// IsClusterPeer reports whether p authenticated as another node of the cluster: by the
// shared peer token, or by an mTLS node certificate (a peer ID and the cluster:peers group).
// Agent mTLS certificates carry neither, so they are never cluster peers.
func (p Principal) IsClusterPeer() bool {
	switch p.AuthMethod {
	case "peer_token":
		return true
	case "mtls":
		return p.PeerID != "" && slices.Contains(p.Groups, groupClusterPeers)
	}
	return false
}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}

// CallerFromContext returns the authenticated caller of a request when it names
// one: a principal with a subject that is neither loopback nor a cluster peer
// token. Calls without authentication, over loopback or between peers report
// false.
func CallerFromContext(ctx context.Context) (Principal, bool) {
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.Subject == "" || p.AuthMethod == "loopback" || p.AuthMethod == "peer_token" {
		return Principal{}, false
	}
	return p, true
}
