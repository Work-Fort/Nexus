// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func TestInitAuth_PeerTokenFileAndNoSourceIPBypass(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.hujson")
	if err := os.WriteFile(policyPath, []byte(`{
		"nexus": [
			{"principals": ["operator"], "capabilities": ["*"]}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "peer-token")
	const secret = "shared-peer-secret-test"
	if err := os.WriteFile(tokenPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		DB: filepath.Join(dir, "sched.db"),
		Auth: &config.AuthConfig{
			PolicyFile:    policyPath,
			PeerTokenFile: tokenPath,
		},
	}
	cfg.Peers.List = []config.PeerConfig{
		{Name: "peer-a", URL: "http://198.51.100.2:8377"},
	}

	dbPolicy := &auth.StorePolicyHolder{}
	mw, _, _, policyFn, gotTok, err := initAuth(context.Background(), cfg, nil, dbPolicy, nil)
	if err != nil {
		t.Fatalf("initAuth: %v", err)
	}
	// the legacy policy file applies only until a database revision is seeded
	if policyFn == nil || dbPolicy.Legacy == nil || policyFn() != dbPolicy.Legacy() {
		t.Fatal("legacy policy file must back the database policy holder until it is seeded")
	}
	if gotTok != secret {
		t.Fatalf("resolved token mismatch")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/queue", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /v1/peers", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(mw(mux))
	defer srv.Close()

	// Unauthenticated call from configured peer IP must fail closed with 401.
	for _, path := range []string{"/v1/queue", "/v1/peers"} {
		req := httptest.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.RemoteAddr = "198.51.100.2:41234"
		rw := httptest.NewRecorder()
		mw(mux).ServeHTTP(rw, req)
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated peer %s status = %d, want 401", path, rw.Code)
		}
	}

	// Peer client transport carrying the shared token succeeds over HTTP.
	peerClient := &http.Client{Transport: auth.NewPeerTokenTransport(srv.Client().Transport, gotTok)}
	for _, path := range []string{"/v1/queue", "/v1/peers"} {
		resp, err := peerClient.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("peer %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("authenticated peer %s status = %d, want 200", path, resp.StatusCode)
		}
	}

	// Missing or empty peer_token_file must fail closed.
	missingCfg := &config.Config{
		DB:   filepath.Join(dir, "sched2.db"),
		Auth: &config.AuthConfig{PeerTokenFile: filepath.Join(dir, "missing")},
	}
	if _, _, _, _, _, err := initAuth(context.Background(), missingCfg, nil, nil, nil); err == nil {
		t.Fatal("expected error for missing peer_token_file, got nil")
	}

	emptyPath := filepath.Join(dir, "empty-token")
	if err := os.WriteFile(emptyPath, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCfg := &config.Config{
		DB:   filepath.Join(dir, "sched3.db"),
		Auth: &config.AuthConfig{PeerTokenFile: emptyPath},
	}
	if _, _, _, _, _, err := initAuth(context.Background(), emptyCfg, nil, nil, nil); err == nil {
		t.Fatal("expected error for empty peer_token_file, got nil")
	}
}
