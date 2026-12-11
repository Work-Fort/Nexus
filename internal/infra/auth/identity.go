// SPDX-License-Identifier: Apache-2.0
package auth

import "context"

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

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}
