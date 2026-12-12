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

func TestMiddleware_PeerTokenAndNoSourceIPBypass(t *testing.T) {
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

	const peerSecret = "test-cluster-peer-secret-value"
	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys:       val,
		Policy:        pe,
		PeerToken:     peerSecret,
		AllowLoopback: true,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			w.Header().Set("X-Test-AuthMethod", p.AuthMethod)
		}
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Unauthenticated requests from peer IPs return 401 across all cluster/read/admin routes,
	// including with forged X-Nexus-Forwarded-By headers.
	for _, tc := range []struct {
		method string
		path   string
		header map[string]string
	}{
		{method: http.MethodGet, path: "/v1/queue"},
		{method: http.MethodGet, path: "/v1/peers"},
		{method: http.MethodGet, path: "/v1/status"},
		{method: http.MethodGet, path: "/v1/images"},
		{method: http.MethodGet, path: "/v1/images/export"},
		{method: http.MethodGet, path: "/v1/claims"},
		{method: http.MethodPost, path: "/v1/claims"},
		{method: http.MethodPost, path: "/v1/raft/msg"},
		{method: http.MethodPost, path: "/v1/worker/leases"},
		{method: http.MethodPost, path: "/v1/cluster/sync"},
		{method: http.MethodPost, path: "/v1/admin/keys", header: map[string]string{"X-Nexus-Forwarded-By": "node-2"}},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "100.64.0.2:41234"
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated peer IP %s %s status = %d, want 401", tc.method, tc.path, rw.Code)
		}
	}

	// 2. Exempt health routes stay 200 without authentication.
	for _, path := range []string{"/v1/health", "/v1/health/leader"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "100.64.0.2:41234"
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("exempt %s status = %d, want 200", path, rw.Code)
		}
	}

	// 3. Loopback requests carrying proxy forwarding headers are rejected (401), while direct loopback passes.
	for _, hdr := range []struct{ k, v string }{
		{"X-Forwarded-For", "100.64.0.9"},
		{"Forwarded", "for=100.64.0.9"},
		{"X-Real-IP", "100.64.0.9"},
		{"X-Forwarded-Host", "nexus.example"},
		{"X-Forwarded-Proto", "https"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/queue", nil)
		req.RemoteAddr = "127.0.0.1:41234"
		req.Header.Set(hdr.k, hdr.v)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("proxied loopback with %s status = %d, want 401", hdr.k, rw.Code)
		}
	}
	directLoopReq := httptest.NewRequest(http.MethodGet, "/v1/queue", nil)
	directLoopReq.RemoteAddr = "127.0.0.1:41234"
	directLoopRW := httptest.NewRecorder()
	h.ServeHTTP(directLoopRW, directLoopReq)
	if directLoopRW.Code != http.StatusOK {
		t.Fatalf("direct loopback GET /v1/queue status = %d, want 200", directLoopRW.Code)
	}

	// 4. Valid Bearer peer token and valid X-Nexus-Peer-Token succeed across internal and read routes.
	for _, hdrName := range []string{"Authorization", auth.HeaderPeerToken} {
		for _, tc := range []struct{ method, path string }{
			{http.MethodGet, "/v1/queue"},
			{http.MethodGet, "/v1/peers"},
			{http.MethodPost, "/v1/raft/msg"},
			{http.MethodPost, "/v1/claims"},
			{http.MethodPost, "/v1/admin/keys"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "100.64.0.2:41234"
			if hdrName == "Authorization" {
				req.Header.Set("Authorization", "Bearer "+peerSecret)
			} else {
				req.Header.Set(auth.HeaderPeerToken, peerSecret)
			}
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			if rw.Code != http.StatusOK {
				t.Fatalf("%s peer token %s %s status = %d, want 200", hdrName, tc.method, tc.path, rw.Code)
			}
		}
	}

	// 5. Wrong X-Nexus-Peer-Token fails with 401 even on loopback and never echoes secret.
	badPeerHdrSecret := "wrong-peer-secret-value"
	badPeerReq := httptest.NewRequest(http.MethodGet, "/v1/queue", nil)
	badPeerReq.RemoteAddr = "127.0.0.1:41234"
	badPeerReq.Header.Set(auth.HeaderPeerToken, badPeerHdrSecret)
	badPeerRW := httptest.NewRecorder()
	h.ServeHTTP(badPeerRW, badPeerReq)
	if badPeerRW.Code != http.StatusUnauthorized {
		t.Fatalf("wrong peer header on loopback status = %d, want 401", badPeerRW.Code)
	}
	if strings.Contains(badPeerRW.Body.String(), badPeerHdrSecret) {
		t.Fatalf("401 response echoed wrong peer token")
	}

	// 6. Limited Bearer nxk_ is denied on POST /v1/admin/keys -> 403, and sending both limited Authorization
	// and X-Nexus-Peer-Token is rejected (401), never elevated.
	reqAuth := httptest.NewRequest(http.MethodPost, "/v1/admin/keys", nil)
	reqAuth.RemoteAddr = "100.64.0.2:41234"
	reqAuth.Header.Set("Authorization", "Bearer "+raw)
	rwAuth := httptest.NewRecorder()
	h.ServeHTTP(rwAuth, reqAuth)
	if rwAuth.Code != http.StatusForbidden {
		t.Fatalf("limited key POST /v1/admin/keys status = %d, want 403", rwAuth.Code)
	}

	mixedReq := httptest.NewRequest(http.MethodPost, "/v1/admin/keys", nil)
	mixedReq.RemoteAddr = "100.64.0.2:41234"
	mixedReq.Header.Set("Authorization", "Bearer "+raw)
	mixedReq.Header.Set(auth.HeaderPeerToken, peerSecret)
	mixedRW := httptest.NewRecorder()
	h.ServeHTTP(mixedRW, mixedReq)
	if mixedRW.Code != http.StatusUnauthorized {
		t.Fatalf("mixed Authorization + X-Nexus-Peer-Token status = %d, want 401", mixedRW.Code)
	}
}

func TestNewPeerTokenTransport(t *testing.T) {
	t.Parallel()

	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	hc := &http.Client{Transport: auth.NewPeerTokenTransport(srv.Client().Transport, "  secret-peer-tok  ")}

	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/queue", nil)
	resp1, err := hc.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if got := req1.Header.Get("Authorization"); got != "" {
		t.Fatalf("caller request header mutated: got %q, want empty", got)
	}

	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/queue", nil)
	req2.Header.Set("Authorization", "Bearer caller-oidc-jwt")
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()

	if len(seen) != 2 || seen[0] != "Bearer secret-peer-tok" || seen[1] != "Bearer caller-oidc-jwt" {
		t.Fatalf("seen headers = %v, want [Bearer secret-peer-tok, Bearer caller-oidc-jwt]", seen)
	}
}
