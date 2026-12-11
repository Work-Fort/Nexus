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
