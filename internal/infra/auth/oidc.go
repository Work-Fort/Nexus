// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCConfig configures generic OpenID Connect JWT bearer authentication via go-oidc/v3.
type OIDCConfig struct {
	Enabled      bool
	IssuerURL    string
	Audience     string
	GroupsClaim  string
	SubjectClaim string
	HTTPClient   *http.Client
}

// OIDCVerifier validates OIDC ID/access JWTs against a discovered JWKS endpoint.
type OIDCVerifier struct {
	cfg      OIDCConfig
	verifier *oidc.IDTokenVerifier
}

// NewOIDCVerifier discovers the OIDC provider at cfg.IssuerURL and builds an IDTokenVerifier.
func NewOIDCVerifier(ctx context.Context, cfg OIDCConfig) (*OIDCVerifier, error) {
	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return nil, errors.New("oidc issuer_url is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("oidc audience is required")
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.SubjectClaim == "" {
		cfg.SubjectClaim = "sub"
	}
	provCtx := ctx
	if cfg.HTTPClient != nil {
		provCtx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}
	provider, err := oidc.NewProvider(provCtx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discover %q: %w", cfg.IssuerURL, err)
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID: cfg.Audience,
	})
	return &OIDCVerifier{
		cfg:      cfg,
		verifier: verifier,
	}, nil
}

// VerifyRequest parses and verifies a Bearer JWT from r and returns its Principal.
func (v *OIDCVerifier) VerifyRequest(ctx context.Context, r *http.Request) (Principal, error) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return Principal{}, errors.New("missing bearer token")
	}
	rawToken := strings.TrimSpace(hdr[7:])
	if rawToken == "" {
		return Principal{}, errors.New("empty bearer token")
	}

	verifyCtx := ctx
	if v.cfg.HTTPClient != nil {
		verifyCtx = oidc.ClientContext(ctx, v.cfg.HTTPClient)
	}
	idToken, err := v.verifier.Verify(verifyCtx, rawToken)
	if err != nil {
		return Principal{}, fmt.Errorf("verify token: %w", err)
	}

	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return Principal{}, fmt.Errorf("decode token claims: %w", err)
	}

	// A subject from a claim users can choose is qualified right away, so it can
	// never equal an agent's or peer's name anywhere Nexus compares identities
	// (policy, runs_as, owners). The provider's own "sub" stays bare.
	subject, subjectClaim := idToken.Subject, "sub"
	if !SubjectClaimIsAssigned(v.cfg.SubjectClaim) {
		if s, ok := claims[v.cfg.SubjectClaim].(string); ok && strings.TrimSpace(s) != "" {
			subject, subjectClaim = OIDCIdentityPrefix+strings.TrimSpace(s), v.cfg.SubjectClaim
		}
	}
	// The email is an identity only when the provider vouches for it.
	email := ""
	if e, ok := claims["email"].(string); ok && claimTrue(claims["email_verified"]) {
		email = strings.TrimSpace(e)
	}
	var groups []string
	for _, g := range extractStringSlice(claims[v.cfg.GroupsClaim]) {
		if !reservedTokenGroup(g) {
			groups = append(groups, g)
		}
	}

	return Principal{
		Subject:      subject,
		Email:        email,
		Groups:       groups,
		AuthMethod:   "oidc",
		Claims:       claims,
		SubjectClaim: subjectClaim,
	}, nil
}

// claimTrue reports whether a boolean claim is true. Some providers send it as
// the string "true".
func claimTrue(raw any) bool {
	switch v := raw.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

func extractStringSlice(raw any) []string {
	switch tv := raw.(type) {
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if tv != "" {
			return []string{tv}
		}
	}
	return nil
}
