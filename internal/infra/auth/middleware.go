// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

// MiddlewareConfig configures authentication and HuJSON policy enforcement for HTTP servers.
type MiddlewareConfig struct {
	OIDC             *OIDCVerifier
	MTLS             MTLSConfig
	APIKeys          APIKeyValidator
	Policy           *PolicyEngine
	PolicyProvider   func() *PolicyEngine
	TrustedPeerCheck func(remoteAddr string) bool
	AllowLoopback    bool
	RequireAuth      bool
	ExemptPaths      []string
}

var defaultExemptPaths = []string{"/healthz", "/v1/health", "/v1/health/leader", "/ui/", "/ui/*"}

func (cfg MiddlewareConfig) effectivePolicy() *PolicyEngine {
	if cfg.PolicyProvider != nil {
		if p := cfg.PolicyProvider(); p != nil {
			return p
		}
	}
	return cfg.Policy
}

// Middleware wraps next with mTLS/API-key/OIDC/loopback authentication and HuJSON policy enforcement.
// When OIDC == nil, !MTLS.Enabled, !RequireAuth, and no Policy/PolicyProvider is configured:
// requests without nxk_ bearer keys pass through directly, while nxk_ keys are validated when sent.
func Middleware(cfg MiddlewareConfig, next http.Handler) http.Handler {
	if cfg.OIDC == nil && !cfg.MTLS.Enabled && cfg.Policy == nil && cfg.PolicyProvider == nil && !cfg.RequireAuth && cfg.APIKeys == nil {
		return next
	}
	exempt := cfg.ExemptPaths
	if len(exempt) == 0 {
		exempt = defaultExemptPaths
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if matchPaths(exempt, r.URL.Path) {
			next.ServeHTTP(rw, r)
			return
		}

		policy := cfg.effectivePolicy()
		enforceAuth := cfg.OIDC != nil || cfg.MTLS.Enabled || policy != nil || cfg.RequireAuth
		if !enforceAuth {
			if (r.URL.Path == "/v1/admin" || strings.HasPrefix(r.URL.Path, "/v1/admin/")) && !isLoopbackRemote(r.RemoteAddr) {
				writeAuthError(rw, http.StatusForbidden, "forbidden", "admin endpoints require loopback or configured auth policy")
				return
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

		if policy != nil && strings.TrimSpace(r.Header.Get("Authorization")) == "" &&
			cfg.TrustedPeerCheck != nil && cfg.TrustedPeerCheck(r.RemoteAddr) {
			peerHost := remoteHost(r.RemoteAddr)
			if isClusterInternalPath(r.Method, r.URL.Path) ||
				(strings.TrimSpace(r.Header.Get("X-Nexus-Forwarded-By")) != "" &&
					(r.URL.Path == "/v1/admin/keys" || strings.HasPrefix(r.URL.Path, "/v1/admin/keys/"))) {
				peerP := Principal{
					Subject:    "peer:" + peerHost,
					AuthMethod: "peer",
					Groups:     []string{"system:peer"},
				}
				next.ServeHTTP(rw, r.WithContext(WithPrincipal(r.Context(), peerP)))
				return
			}
		}

		p, ok, errMsg := authenticateRequest(cfg, r)
		if !ok {
			rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
			writeAuthError(rw, http.StatusUnauthorized, "unauthorized", errMsg)
			return
		}

		if policy != nil {
			allowed, reason := policy.Evaluate(p, r.Method, r.URL.Path)
			if !allowed {
				writeAuthError(rw, http.StatusForbidden, "forbidden", reason)
				return
			}
		}

		next.ServeHTTP(rw, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

func authenticateRequest(cfg MiddlewareConfig, r *http.Request) (Principal, bool, string) {
	if cfg.MTLS.Enabled {
		if p, ok := ExtractMTLSPrincipal(r, cfg.MTLS.AllowedPeers); ok {
			return p, true, ""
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

	if cfg.AllowLoopback && isLoopbackRemote(r.RemoteAddr) {
		return Principal{
			Subject:    "loopback",
			AuthMethod: "loopback",
			Groups:     []string{"system:loopback"},
		}, true, ""
	}

	return Principal{}, false, "valid authentication credentials required"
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

func isClusterInternalPath(method, reqPath string) bool {
	switch {
	case reqPath == "/v1/raft" || strings.HasPrefix(reqPath, "/v1/raft/"),
		reqPath == "/v1/gossip" || strings.HasPrefix(reqPath, "/v1/gossip/"),
		reqPath == "/v1/worker" || strings.HasPrefix(reqPath, "/v1/worker/"),
		reqPath == "/v1/tier" || strings.HasPrefix(reqPath, "/v1/tier/"),
		reqPath == "/v1/storage/receive" || strings.HasPrefix(reqPath, "/v1/storage/receive/"),
		reqPath == "/v1/cache" || strings.HasPrefix(reqPath, "/v1/cache/"),
		reqPath == "/v1/cluster/placements" || reqPath == "/v1/cluster/placed" || strings.HasPrefix(reqPath, "/v1/cluster/placed/"),
		reqPath == "/v1/cluster/sync" || reqPath == "/v1/cluster/state" || reqPath == "/v1/cluster/consensus",
		reqPath == "/v1/cluster/members" || strings.HasPrefix(reqPath, "/v1/cluster/members/"):
		return true
	}
	if method == http.MethodGet || method == http.MethodHead {
		switch reqPath {
		case "/v1/status", "/v1/queue", "/v1/images", "/v1/images/export", "/v1/claims", "/v1/node/status", "/v1/node/telemetry", "/v1/peers":
			return true
		}
	}
	if method == http.MethodPost && reqPath == "/v1/claims" {
		return true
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
