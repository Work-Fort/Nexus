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
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, auth.ArtifactLinkPathPrefix + "v1.abc.def", http.StatusTeapot},
		{http.MethodHead, auth.ArtifactLinkPathPrefix + "v1.abc.def", http.StatusTeapot},
		{http.MethodGet, "/v1/jobs", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links", http.StatusUnauthorized},
		// only one clean token segment directly under the prefix, and only GET or HEAD
		{http.MethodGet, "/v1/artifact-links/", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links/../v1/jobs", http.StatusUnauthorized},
		{http.MethodPost, "/v1/artifact-links/../v1/vms", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links/a/b", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links/.", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links/..", http.StatusUnauthorized},
		{http.MethodGet, "/v1/artifact-links//x", http.StatusUnauthorized},
		{http.MethodPost, "/v1/artifact-links/v1.a.b", http.StatusUnauthorized},
		{http.MethodPut, "/v1/artifact-links/v1.a.b", http.StatusUnauthorized},
		{http.MethodDelete, "/v1/artifact-links/v1.a.b", http.StatusUnauthorized},
	} {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(c.method, "/", nil)
		r.URL.Path = c.path // set raw so the request is not cleaned before the middleware
		r.RemoteAddr = "192.0.2.10:1234"
		h.ServeHTTP(rr, r)
		if rr.Code != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, rr.Code, c.want)
		}
	}
}
