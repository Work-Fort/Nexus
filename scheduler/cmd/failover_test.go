// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCLI_DaemonsFailoverList(t *testing.T) {
	deadSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	var authHeader atomic.Value
	var configHits atomic.Int32
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/config/builds":
			authHeader.Store(r.Header.Get("Authorization"))
			configHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer liveSrv.Close()

	rootDir := t.TempDir()
	xdg := filepath.Join(rootDir, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("XDG_DATA_HOME", xdg)
	t.Setenv("NEXUS_SCHEDULER__URL", "")
	t.Setenv("NEXUS_DAEMONS", "")
	t.Setenv("NEXUS_TOKEN", "")
	t.Setenv("NEXUS_IDENTITY", "")
	t.Setenv("NEXUS_CREDENTIALS_FILE", "")
	t.Setenv("NEXUS_TOKEN_FILE", "")

	repo := filepath.Join(rootDir, "repo")
	sub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(filepath.Join(repo, ".nexus", "identities"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgYAML := "identity: ci-agent\ndaemons:\n  - " + deadURL + "\n  - " + liveSrv.URL + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".nexus", "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".nexus", "identities", "ci-agent"), []byte("nxk_failover_test_token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	cmd := newRoot(t)
	var out strings.Builder
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"config", "builds", "get"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("nexus config builds get failed: %v (output=%q)", err, out.String())
	}

	if configHits.Load() != 1 {
		t.Fatalf("liveSrv /v1/config/builds hits = %d, want 1", configHits.Load())
	}
	if gotAuth, _ := authHeader.Load().(string); gotAuth != "Bearer nxk_failover_test_token" {
		t.Fatalf("Authorization = %q, want Bearer nxk_failover_test_token", gotAuth)
	}
}
