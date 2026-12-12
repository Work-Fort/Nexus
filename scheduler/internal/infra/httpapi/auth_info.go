// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"net/http"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// AuthMeResponse summarizes the authenticated caller and UI capability gates.
type AuthMeResponse struct {
	Authenticated bool   `json:"authenticated"`
	Subject       string `json:"subject,omitempty"`
	Email         string `json:"email,omitempty"`
	CanConsole    bool   `json:"can_console"`
	IsAdmin       bool   `json:"is_admin"`
}

// RegisterAuthInfo mounts GET /v1/auth/me so embedded and standalone UIs can
// inspect effective caller permissions (such as vm:exec console access).
func RegisterAuthInfo(mux *http.ServeMux, policyFn func() *auth.PolicyEngine) {
	mux.HandleFunc("GET /v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		p, hasPrincipal := auth.PrincipalFromContext(r.Context())
		var policy *auth.PolicyEngine
		if policyFn != nil {
			policy = policyFn()
		}

		resp := AuthMeResponse{
			Authenticated: hasPrincipal,
			Subject:       p.Subject,
			Email:         p.Email,
		}
		if policy == nil {
			resp.CanConsole = true
			resp.IsAdmin = true
		} else if hasPrincipal {
			resp.CanConsole, _ = policy.Evaluate(p, http.MethodGet, "/v1/vms/_/console")
			resp.IsAdmin, _ = policy.Evaluate(p, http.MethodGet, "/v1/admin/keys")
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
