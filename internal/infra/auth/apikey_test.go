// SPDX-License-Identifier: Apache-2.0
package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

type fakeKeyValidator map[string]auth.Principal

func (f fakeKeyValidator) ValidateAPIKey(_ context.Context, rawToken string) (auth.Principal, error) {
	if p, ok := f[auth.HashAPIKey(rawToken)]; ok {
		return p, nil
	}
	return auth.Principal{}, auth.ErrInvalidAPIKey
}

func TestGenerateAPIKeyAndMiddleware(t *testing.T) {
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(raw, auth.KeyPrefix) {
		t.Fatalf("raw key %q missing prefix %q", raw, auth.KeyPrefix)
	}
	if hash != auth.HashAPIKey(raw) || len(hash) != 64 {
		t.Fatalf("unexpected hash %q", hash)
	}

	val := fakeKeyValidator{
		hash: {Subject: "agent-scope-antigravity", AuthMethod: "apikey"},
	}

	// Open cluster mode (no OIDC/MTLS/Policy): unauthenticated traffic passes, valid nxk_ attaches Principal,
	// and invalid nxk_ fails with 401 without echoing the raw secret.
	openHandler := auth.Middleware(auth.MiddlewareConfig{APIKeys: val}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.PrincipalFromContext(r.Context())
		if ok {
			_, _ = w.Write([]byte("principal:" + p.Subject))
			return
		}
		_, _ = w.Write([]byte("anon"))
	}))

	anonRW := httptest.NewRecorder()
	openHandler.ServeHTTP(anonRW, httptest.NewRequest(http.MethodGet, "/v1/vms", nil))
	if anonRW.Code != http.StatusOK || anonRW.Body.String() != "anon" {
		t.Fatalf("open anon = (%d, %q), want (200, anon)", anonRW.Code, anonRW.Body.String())
	}

	goodReq := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	goodReq.Header.Set("Authorization", "Bearer "+raw)
	goodRW := httptest.NewRecorder()
	openHandler.ServeHTTP(goodRW, goodReq)
	if goodRW.Code != http.StatusOK || goodRW.Body.String() != "principal:agent-scope-antigravity" {
		t.Fatalf("open valid key = (%d, %q)", goodRW.Code, goodRW.Body.String())
	}

	badSecret := "nxk_deadbeef_secret_value"
	badReq := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	badReq.Header.Set("Authorization", "Bearer "+badSecret)
	badRW := httptest.NewRecorder()
	openHandler.ServeHTTP(badRW, badReq)
	if badRW.Code != http.StatusUnauthorized {
		t.Fatalf("open invalid key status = %d, want 401", badRW.Code)
	}
	if strings.Contains(badRW.Body.String(), badSecret) {
		t.Fatalf("401 response echoed secret key: %s", badRW.Body.String())
	}
}

func TestMiddleware_AdminRoutesRequireLoopbackWithoutPolicy(t *testing.T) {
	t.Parallel()

	val := fakeKeyValidator{}
	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys:       val,
		AllowLoopback: true,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	remoteAdmin := httptest.NewRequest(http.MethodPost, "/v1/admin/keys", nil)
	remoteAdmin.RemoteAddr = "203.0.113.10:1234"
	remoteAdminRW := httptest.NewRecorder()
	h.ServeHTTP(remoteAdminRW, remoteAdmin)
	if remoteAdminRW.Code != http.StatusForbidden {
		t.Fatalf("remote POST /v1/admin/keys status = %d, want 403", remoteAdminRW.Code)
	}

	loopAdmin := httptest.NewRequest(http.MethodPost, "/v1/admin/keys", nil)
	loopAdmin.RemoteAddr = "127.0.0.1:1234"
	loopAdminRW := httptest.NewRecorder()
	h.ServeHTTP(loopAdminRW, loopAdmin)
	if loopAdminRW.Code != http.StatusOK {
		t.Fatalf("loopback POST /v1/admin/keys status = %d, want 200", loopAdminRW.Code)
	}

	remoteStatus := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	remoteStatus.RemoteAddr = "203.0.113.10:1234"
	remoteStatusRW := httptest.NewRecorder()
	h.ServeHTTP(remoteStatusRW, remoteStatus)
	if remoteStatusRW.Code != http.StatusOK {
		t.Fatalf("remote GET /v1/status status = %d, want 200", remoteStatusRW.Code)
	}
}

func TestMiddleware_TrustedPeerClusterInternalPaths(t *testing.T) {
	t.Parallel()

	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	val := fakeKeyValidator{
		hash: {Subject: "agent-limited", AuthMethod: "apikey"},
	}
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-limited"], "capabilities": ["vm:launch"], "limits": {"max_vms": 1}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys: val,
		Policy:  pe,
		TrustedPeerCheck: func(remoteAddr string) bool {
			return strings.HasPrefix(remoteAddr, "100.64.0.2:")
		},
		AllowLoopback: true,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Trusted peer IP without Authorization succeeds on internal cluster paths + forwarded admin key calls.
	for _, tc := range []struct {
		method string
		path   string
		header map[string]string
	}{
		{method: http.MethodPost, path: "/v1/raft/msg"},
		{method: http.MethodPost, path: "/v1/worker/leases"},
		{method: http.MethodGet, path: "/v1/status"},
		{method: http.MethodGet, path: "/v1/images/export"},
		{method: http.MethodGet, path: "/v1/claims"},
		{method: http.MethodPost, path: "/v1/claims"},
		{method: http.MethodPost, path: "/v1/admin/keys", header: map[string]string{"X-Nexus-Forwarded-By": "node-2"}},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "100.64.0.2:41234"
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("trusted peer %s %s status = %d, want 200", tc.method, tc.path, rw.Code)
		}
	}

	// 2. Trusted peer IP without Authorization is rejected (401) on public non-internal mutation routes.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/vms"},
		{http.MethodPost, "/v1/images/import"},
	} {
		reqVM := httptest.NewRequest(tc.method, tc.path, nil)
		reqVM.RemoteAddr = "100.64.0.2:41234"
		rwVM := httptest.NewRecorder()
		h.ServeHTTP(rwVM, reqVM)
		if rwVM.Code != http.StatusUnauthorized {
			t.Fatalf("trusted peer unauthed %s %s status = %d, want 401", tc.method, tc.path, rwVM.Code)
		}
	}

	// 3. Untrusted remote IP without Authorization is rejected (401) on internal cluster paths,
	// while exempt /v1/health/leader stays unauthenticated (200).
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/raft/msg"},
		{http.MethodGet, "/v1/status"},
		{http.MethodGet, "/v1/images/export"},
		{http.MethodPost, "/v1/claims"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "203.0.113.99:41234"
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("untrusted %s %s status = %d, want 401", tc.method, tc.path, rw.Code)
		}
	}
	healthLeadReq := httptest.NewRequest(http.MethodGet, "/v1/health/leader", nil)
	healthLeadReq.RemoteAddr = "203.0.113.99:41234"
	healthLeadRW := httptest.NewRecorder()
	h.ServeHTTP(healthLeadRW, healthLeadReq)
	if healthLeadRW.Code != http.StatusOK {
		t.Fatalf("untrusted GET /v1/health/leader status = %d, want 200", healthLeadRW.Code)
	}

	// 4. Trusted peer IP WITH restricted Bearer nxk_ is still checked against policy -> 403 on admin keys.
	reqAuth := httptest.NewRequest(http.MethodPost, "/v1/admin/keys", nil)
	reqAuth.RemoteAddr = "100.64.0.2:41234"
	reqAuth.Header.Set("Authorization", "Bearer "+raw)
	rwAuth := httptest.NewRecorder()
	h.ServeHTTP(rwAuth, reqAuth)
	if rwAuth.Code != http.StatusForbidden {
		t.Fatalf("trusted peer with limited key POST /v1/admin/keys status = %d, want 403", rwAuth.Code)
	}
}
