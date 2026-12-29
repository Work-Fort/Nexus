// SPDX-License-Identifier: Apache-2.0
package auth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A signed artifact link is its own credential: the viewer has no Nexus identity, so the
// download route passes authentication (the origin checks the token), even with custom
// exempt paths; every other route still needs it.
func TestArtifactLinkRouteSkipsAuthentication(t *testing.T) {
	h := auth.Middleware(auth.MiddlewareConfig{RequireAuth: true, ExemptPaths: []string{"/v1/health"}},
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for path, want := range map[string]int{
		auth.ArtifactLinkPathPrefix + "v1.abc.def": http.StatusTeapot,
		"/v1/jobs":                                 http.StatusUnauthorized,
		"/v1/artifact-links":                       http.StatusUnauthorized,
	} {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "192.0.2.10:1234"
		h.ServeHTTP(rr, r)
		if rr.Code != want {
			t.Errorf("%s: %d, want %d", path, rr.Code, want)
		}
	}
}
