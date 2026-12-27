// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"slices"
	"strings"
)

// OIDCIdentityPrefix qualifies a person authenticated by OIDC in the policy, in
// runs_as and as a resource owner: "oidc:<subject>". It keeps a person apart from
// an agent or peer that has the same name.
const OIDCIdentityPrefix = "oidc:"

// SubjectClaimIsAssigned reports whether the OIDC claim names a subject the
// identity provider assigns ("sub", the default) rather than one a user can choose.
func SubjectClaimIsAssigned(claim string) bool {
	claim = strings.TrimSpace(claim)
	return claim == "" || claim == "sub"
}

// UserChosenSubjectClaims are common OIDC claims whose value a user can pick or
// change at many identity providers.
var UserChosenSubjectClaims = []string{"preferred_username", "name", "email", "nickname", "given_name", "upn", "username"}

type contextKey struct{}

// Principal describes an authenticated caller (mTLS peer certificate, OIDC JWT, or local loopback).
type Principal struct {
	Subject    string         `json:"subject"`
	Email      string         `json:"email,omitempty"`
	Groups     []string       `json:"groups,omitempty"`
	AuthMethod string         `json:"auth_method"` // "mtls", "oidc", "loopback"
	PeerID     string         `json:"peer_id,omitempty"`
	Claims     map[string]any `json:"claims,omitempty"`
	// SubjectClaim is, for OIDC, the token claim Subject came from. With "sub"
	// (or empty) Subject is the provider's own ID; with any other claim Subject
	// is already qualified as "oidc:<value>".
	SubjectClaim string `json:"subject_claim,omitempty"`
	// DevicePeerID is, for a device_peer_mtls principal, the node its dedicated
	// remote-device peer certificate maps to. Such a principal has no subject,
	// peer ID or groups and may use only the /v1/peer/remote-devices/ routes.
	DevicePeerID string `json:"device_peer_id,omitempty"`
}

// IsDevicePeer reports whether p is a node authenticated by its dedicated
// remote-device peer certificate.
func (p Principal) IsDevicePeer() bool {
	return p.AuthMethod == AuthMethodDevicePeer && p.DevicePeerID != ""
}

// IsOIDC reports whether p is a person authenticated by an OIDC token.
func (p Principal) IsOIDC() bool { return p.AuthMethod == "oidc" }

// OIDCSubject is the subject as the token names it, without the "oidc:"
// prefix. Empty for a principal that is not OIDC.
func (p Principal) OIDCSubject() string {
	if !p.IsOIDC() {
		return ""
	}
	if SubjectClaimIsAssigned(p.SubjectClaim) {
		return strings.TrimSpace(p.Subject)
	}
	return strings.TrimPrefix(strings.TrimSpace(p.Subject), OIDCIdentityPrefix)
}

// Identity is p's name where Nexus compares identities: "oidc:<subject>" for
// an OIDC person, the subject otherwise (agents and peers by name).
func (p Principal) Identity() string {
	if p.IsOIDC() {
		if s := p.OIDCSubject(); s != "" {
			return OIDCIdentityPrefix + s
		}
		return ""
	}
	return strings.TrimSpace(p.Subject)
}

// legacyBareSubject reports whether the policy still matches p by its bare
// subject, the form used before OIDC identities were qualified. Only for a
// subject the identity provider assigns, which a user cannot choose.
func (p Principal) legacyBareSubject() bool {
	return p.IsOIDC() && SubjectClaimIsAssigned(p.SubjectClaim) && strings.TrimSpace(p.Subject) != ""
}

// reservedTokenGroup reports whether a group from a token names an identity
// that only Nexus itself gives out (peers, loopback, qualified persons). Such a
// group from an OIDC token is ignored.
func reservedTokenGroup(g string) bool {
	g = strings.TrimPrefix(strings.TrimSpace(g), "group:")
	if g == groupClusterPeers {
		return true
	}
	for _, prefix := range []string{"peer:", "system:", OIDCIdentityPrefix, "agent:", "user:"} {
		if strings.HasPrefix(g, prefix) {
			return true
		}
	}
	return false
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
