package httpapi

import (
	"context"
	"net/http"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// ReloadFunc re-reads the daemon's config and applies what can change live. The error is a
// config that was refused; the live config is then unchanged.
type ReloadFunc func(ctx context.Context) (any, error)

// RegisterAdminReload mounts POST /v1/admin/reload (the same call as SIGHUP).
func RegisterAdminReload(mux *http.ServeMux, reload ReloadFunc, authority *auth.AdminAuthority) {
	mux.Handle("POST /v1/admin/reload", withAdmin(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		res, err := reload(r.Context())
		if err != nil {
			problem(rw, http.StatusBadRequest, "config not reloaded", err.Error())
			return
		}
		writeJSON(rw, http.StatusOK, res)
	}), authority))
}
