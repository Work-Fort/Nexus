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
	OIDC          *OIDCVerifier
	MTLS          MTLSConfig
	Policy        *PolicyEngine
	AllowLoopback bool
	ExemptPaths   []string
}

var defaultExemptPaths = []string{"/healthz", "/v1/health", "/ui/", "/ui/*"}

// Middleware wraps next with mTLS/OIDC/loopback authentication and HuJSON policy enforcement.
// When OIDC == nil, !MTLS.Enabled, and Policy == nil, it is a zero-overhead passthrough.
func Middleware(cfg MiddlewareConfig, next http.Handler) http.Handler {
	if cfg.OIDC == nil && !cfg.MTLS.Enabled && cfg.Policy == nil {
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

		p, ok, errMsg := authenticateRequest(cfg, r)
		if !ok {
			rw.Header().Set("WWW-Authenticate", `Bearer realm="nexus"`)
			writeAuthError(rw, http.StatusUnauthorized, "unauthorized", errMsg)
			return
		}

		if cfg.Policy != nil {
			allowed, reason := cfg.Policy.Evaluate(p, r.Method, r.URL.Path)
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

func isLoopbackRemote(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
