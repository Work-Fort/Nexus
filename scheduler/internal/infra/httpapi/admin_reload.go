package httpapi

import (
	"context"
	"net/http"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// ReloadFunc re-reads the daemon's config and applies what can change live. The error is a
// config that was refused; the live config is then unchanged.
type ReloadFunc func(ctx context.Context) (any, error)

// RegisterAdminReload mounts POST /v1/admin/reload (the same call as SIGHUP). It is a routine
// node operation: node:operate or node:admin may call it, and so may admins of either tier.
func RegisterAdminReload(mux *http.ServeMux, reload ReloadFunc, authority *auth.AdminAuthority) {
	mux.Handle("POST /v1/admin/reload", withNodeOperate(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		res, err := reload(r.Context())
		if err != nil {
			problem(rw, http.StatusBadRequest, "config not reloaded", err.Error())
			return
		}
		writeJSON(rw, http.StatusOK, res)
	}), authority))
}

// withNodeOperate refuses callers that are neither admins (super-admins: bootstrap admins,
// loopback, cluster peers, policy:admin or "*", or anyone while no policy is set; delegated
// admins: policy:delegate, key:admin or admin:keys) nor holders of node:operate or node:admin.
func withNodeOperate(next http.Handler, authority *auth.AdminAuthority) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c := resolveAdminCaller(r, authority)
		if c.tier == auth.TierNone && !hasNodeOperate(r, authority) {
			problem(rw, http.StatusForbidden, "forbidden", "a reload needs node:operate, node:admin or an admin capability")
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func hasNodeOperate(r *http.Request, authority *auth.AdminAuthority) bool {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok || authority == nil || authority.Policy == nil {
		return false
	}
	pe := authority.Policy()
	if pe == nil {
		return false
	}
	for _, c := range []string{auth.CapNodeOperate, auth.CapNodeAdmin} {
		if allowed, _ := pe.CheckCapability(p, c); allowed {
			return true
		}
	}
	return false
}
