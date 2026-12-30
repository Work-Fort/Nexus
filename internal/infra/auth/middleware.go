// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"path"
	"strings"
)

// MiddlewareConfig configures authentication and HuJSON policy enforcement for HTTP servers.
type MiddlewareConfig struct {
	OIDC           *OIDCVerifier
	MTLS           MTLSConfig
	APIKeys        APIKeyValidator
	Policy         *PolicyEngine
	PolicyProvider func() *PolicyEngine
	PeerToken      string
	AllowLoopback  bool
	RequireAuth    bool
	ExemptPaths    []string
	// BootstrapAdmins are protected super-admins (subjects, emails or "group:<token group>")
	// allowed every request whatever the policy says, so a policy can never lock them out.
	BootstrapAdmins []string
	// DevicePeers is the dedicated remote-device peer mTLS identity map
	// (remote_device_peers). Its principals reach only /v1/peer/remote-devices/.
	DevicePeers DevicePeerConfig
}

// ArtifactLinkPathPrefix is the signed artifact download route (a token follows), which
// never takes other authentication.
const ArtifactLinkPathPrefix = "/v1/artifact-links/"

var defaultExemptPaths = []string{"/healthz", "/v1/health", "/v1/health/leader", "/ui/", "/ui/*"}

func (cfg MiddlewareConfig) effectivePolicy() *PolicyEngine {
	if cfg.PolicyProvider != nil {
		if p := cfg.PolicyProvider(); p != nil {
			return p
		}
	}
	return cfg.Policy
}

// isArtifactLinkDownload reports whether r is a GET or HEAD of exactly one clean token
// segment under ArtifactLinkPathPrefix: only that route skips authentication, never a
// path that merely starts with the prefix (a dot segment or a deeper path), nor another method.
func isArtifactLinkDownload(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, ArtifactLinkPathPrefix)
	return ok && rest != "" && rest != "." && rest != ".." && !strings.Contains(rest, "/") && path.Clean(r.URL.Path) == r.URL.Path
}

// Middleware wraps next with mTLS/API-key/OIDC/loopback authentication and HuJSON policy enforcement.
// When OIDC == nil, !MTLS.Enabled, !RequireAuth, and no Policy/PolicyProvider is configured:
// requests without nxk_ bearer keys pass through directly, while nxk_ keys are validated when sent.
func Middleware(cfg MiddlewareConfig, next http.Handler) http.Handler {
	if cfg.OIDC == nil && !cfg.MTLS.Enabled && cfg.Policy == nil && cfg.PolicyProvider == nil && !cfg.RequireAuth && cfg.APIKeys == nil && strings.TrimSpace(cfg.PeerToken) == "" {
		return next
	}
	exempt := cfg.ExemptPaths
	if len(exempt) == 0 {
		exempt = defaultExemptPaths
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		// A signed artifact link is its own credential: the origin checks the token.
		if matchPaths(exempt, r.URL.Path) || isArtifactLinkDownload(r) {
			next.ServeHTTP(rw, r)
			return
		}

		policy := cfg.effectivePolicy()
		enforceAuth := cfg.OIDC != nil || cfg.MTLS.Enabled || policy != nil || cfg.RequireAuth
		if !enforceAuth {
			if (r.URL.Path == "/v1/admin" || strings.HasPrefix(r.URL.Path, "/v1/admin/") || isSharedPolicyPath(r.URL.Path)) && (!isLoopbackRemote(r.RemoteAddr) || hasProxyForwardHeaders(r)) {
				// a webhook subscription's owner may replay it and read its deliveries
				// with its API key (the handler checks the ownership)
				if cfg.APIKeys != nil && webhookOwnerRoute(r.Method, r.URL.Path) {
					if rawKey, hasKey := ExtractBearerAPIKey(r); hasKey {
						p, err := cfg.APIKeys.ValidateAPIKey(r.Context(), rawKey)
						if err != nil || strings.TrimSpace(p.Subject) == "" {
							rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
							writeAuthError(rw, http.StatusUnauthorized, "unauthorized", "invalid API key")
							return
						}
						ctx := withWebhookOwnerCheck(WithPrincipal(r.Context(), p), p.Subject)
						next.ServeHTTP(rw, r.WithContext(ctx))
						return
					}
				}
				writeAuthError(rw, http.StatusForbidden, "forbidden", "admin endpoints require loopback or configured auth policy")
				return
			}
			if peerHdr := strings.TrimSpace(r.Header.Get(HeaderPeerToken)); peerHdr != "" {
				peerTok := strings.TrimSpace(cfg.PeerToken)
				if strings.TrimSpace(r.Header.Get("Authorization")) == "" &&
					peerTok != "" &&
					subtle.ConstantTimeCompare([]byte(peerHdr), []byte(peerTok)) == 1 {
					next.ServeHTTP(rw, r.WithContext(WithPrincipal(r.Context(), peerTokenPrincipal(r.RemoteAddr))))
					return
				}
				rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
				writeAuthError(rw, http.StatusUnauthorized, "unauthorized", "invalid peer token")
				return
			}
			if peerTok := strings.TrimSpace(cfg.PeerToken); peerTok != "" {
				if tok, ok := extractBearerToken(r); ok && subtle.ConstantTimeCompare([]byte(tok), []byte(peerTok)) == 1 {
					next.ServeHTTP(rw, r.WithContext(WithPrincipal(r.Context(), peerTokenPrincipal(r.RemoteAddr))))
					return
				}
			}
			if cfg.APIKeys != nil {
				if rawKey, hasKey := ExtractBearerAPIKey(r); hasKey {
					p, err := cfg.APIKeys.ValidateAPIKey(r.Context(), rawKey)
					if err != nil {
						rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
						writeAuthError(rw, http.StatusUnauthorized, "unauthorized", err.Error())
						return
					}
					next.ServeHTTP(rw, r.WithContext(WithPrincipal(r.Context(), p)))
					return
				}
			}
			next.ServeHTTP(rw, r)
			return
		}

		p, ok, errMsg := authenticateRequest(cfg, r)
		if !ok {
			rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
			writeAuthError(rw, http.StatusUnauthorized, "unauthorized", errMsg)
			return
		}

		ctx := WithPrincipal(r.Context(), p)
		if p.AuthMethod == AuthMethodDevicePeer {
			// Hard fence: a device peer reaches only the peer remote-device routes,
			// whatever the policy says (none, or a wildcard rule). The handler
			// re-evaluates the forwarded caller against the policy.
			if !p.IsDevicePeer() || !IsDevicePeerRoute(r.URL.Path) {
				writeAuthError(rw, http.StatusForbidden, "forbidden", "device-peer certificates may only call "+DevicePeerRoutePrefix)
				return
			}
			next.ServeHTTP(rw, r.WithContext(ctx))
			return
		}
		if policy == nil && len(cfg.BootstrapAdmins) > 0 {
			// Fail closed until the first policy revision is seeded: with bootstrap admins
			// configured, an empty policy admits only them, loopback, the shared peer token
			// and explicitly allowlisted mTLS node peers, never any other valid credential.
			allowed := emptyPolicyAllowed(cfg, p)
			if !allowed && webhookOwnerRoute(r.Method, r.URL.Path) && strings.TrimSpace(p.Subject) != "" {
				allowed, ctx = true, withWebhookOwnerCheck(ctx, p.Subject)
			}
			if !allowed {
				writeAuthError(rw, http.StatusForbidden, "forbidden", "no access policy is set yet: only bootstrap admins may call the API until one is seeded")
				return
			}
		}
		if policy != nil {
			allowed, reason := policy.Evaluate(p, r.Method, r.URL.Path)
			if !allowed && IsBootstrapAdmin(cfg.BootstrapAdmins, p) {
				allowed = true
			}
			if !allowed && webhookOwnerRoute(r.Method, r.URL.Path) && strings.TrimSpace(p.Subject) != "" {
				// not an admin: through only as the subscription's owner (the handler checks)
				allowed, ctx = true, withWebhookOwnerCheck(ctx, p.Subject)
			}
			if !allowed {
				writeAuthError(rw, http.StatusForbidden, "forbidden", reason)
				return
			}
		}

		next.ServeHTTP(rw, r.WithContext(ctx))
	})
}

// emptyPolicyAllowed reports whether p may call any route while no policy is set and
// bootstrap admins are configured (the fail-closed bootstrap state).
func emptyPolicyAllowed(cfg MiddlewareConfig, p Principal) bool {
	switch {
	case IsBootstrapAdmin(cfg.BootstrapAdmins, p):
		return true
	case p.AuthMethod == "loopback" || p.AuthMethod == "peer_token":
		return true
	case p.AuthMethod == "mtls" && p.IsClusterPeer() && len(cfg.MTLS.AllowedPeers) > 0:
		// a node certificate checked against mtls allowed_peers; without that list every
		// client certificate would count as a node peer
		return true
	}
	return false
}

func authenticateRequest(cfg MiddlewareConfig, r *http.Request) (Principal, bool, string) {
	switch p, outcome := authenticateDevicePeer(cfg.DevicePeers, r); outcome {
	case devicePeerOK:
		return p, true, ""
	case devicePeerRejected:
		return Principal{}, false, "device-peer certificate refused"
	}
	if cfg.MTLS.Enabled {
		if p, ok := ExtractMTLSPrincipalWithConfig(r, cfg.MTLS); ok {
			return p, true, ""
		}
	}

	if peerHdr := strings.TrimSpace(r.Header.Get(HeaderPeerToken)); peerHdr != "" {
		peerTok := strings.TrimSpace(cfg.PeerToken)
		if strings.TrimSpace(r.Header.Get("Authorization")) == "" &&
			peerTok != "" &&
			subtle.ConstantTimeCompare([]byte(peerHdr), []byte(peerTok)) == 1 {
			return peerTokenPrincipal(r.RemoteAddr), true, ""
		}
		return Principal{}, false, "invalid peer token"
	}

	if peerTok := strings.TrimSpace(cfg.PeerToken); peerTok != "" {
		if tok, ok := extractBearerToken(r); ok && subtle.ConstantTimeCompare([]byte(tok), []byte(peerTok)) == 1 {
			return peerTokenPrincipal(r.RemoteAddr), true, ""
		}
	}

	if cfg.APIKeys != nil {
		if rawKey, hasKey := ExtractBearerAPIKey(r); hasKey {
			p, err := cfg.APIKeys.ValidateAPIKey(r.Context(), rawKey)
			if err != nil {
				return Principal{}, false, err.Error()
			}
			return p, true, ""
		}
	}

	if cfg.OIDC != nil {
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			p, err := cfg.OIDC.VerifyRequest(r.Context(), r)
			if err != nil {
				return Principal{}, false, err.Error()
			}
			return p, true, ""
		}
	}

	if cfg.AllowLoopback && isLoopbackRemote(r.RemoteAddr) && !hasProxyForwardHeaders(r) {
		return Principal{
			Subject:    "loopback",
			AuthMethod: "loopback",
			Groups:     []string{"system:loopback"},
		}, true, ""
	}

	return Principal{}, false, "valid authentication credentials required"
}

func peerTokenPrincipal(remoteAddr string) Principal {
	return Principal{
		Subject:    "peer:" + remoteHost(remoteAddr),
		AuthMethod: "peer_token",
		Groups:     []string{"system:peer"},
	}
}

func extractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func remoteHost(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

func isLoopbackRemote(remoteAddr string) bool {
	ip := net.ParseIP(remoteHost(remoteAddr))
	return ip != nil && ip.IsLoopback()
}

func hasProxyForwardHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, h := range []string{
		"X-Forwarded-For",
		"Forwarded",
		"X-Real-IP",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
	} {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return true
		}
	}
	return false
}

func writeAuthError(rw http.ResponseWriter, status int, title, detail string) {
	rw.Header().Set("Content-Type", "application/problem+json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(map[string]any{
		"status": status,
		"title":  title,
		"detail": detail,
	})
}

// isSharedPolicyPath reports whether p is under the shared policy API, which is admin-only
// like /v1/admin.
func isSharedPolicyPath(p string) bool {
	return p == "/v1/policy/shared" || strings.HasPrefix(p, "/v1/policy/shared/")
}
