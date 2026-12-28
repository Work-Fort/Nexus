// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// OIDCIdentityPrefix qualifies a person authenticated by OIDC in the policy, in
// runs_as and as a resource owner: "oidc:<subject>". It keeps a person apart from
// an agent or peer that has the same name.
const OIDCIdentityPrefix = domain.OIDCIdentityPrefix

// SubjectClaimIsAssigned reports whether the OIDC claim names a subject the
// identity provider assigns ("sub", the default) rather than one a user can choose.
func SubjectClaimIsAssigned(claim string) bool { return domain.SubjectClaimIsAssigned(claim) }

// UserChosenSubjectClaims are common OIDC claims whose value a user can pick or
// change at many identity providers.
var UserChosenSubjectClaims = []string{"preferred_username", "name", "email", "nickname", "given_name", "upn", "username"}

// Principal describes an authenticated caller. It lives in the domain so the
// application layers can read it without depending on this adapter.
type Principal = domain.Principal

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

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return domain.WithPrincipal(ctx, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	return domain.PrincipalFromContext(ctx)
}

// CallerFromContext returns the authenticated caller of a request when it names
// one (see domain.CallerFromContext).
func CallerFromContext(ctx context.Context) (Principal, bool) {
	return domain.CallerFromContext(ctx)
}
