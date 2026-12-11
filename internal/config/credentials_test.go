// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/config"
)

func writeCredFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveClientCredentials_WorkspaceAndXDGFallback(t *testing.T) {
	root := t.TempDir()
	xdg := filepath.Join(root, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("NEXUS_CREDENTIALS_FILE", "")
	t.Setenv("NEXUS_TOKEN_FILE", "")
	t.Setenv("NEXUS_TOKEN", "")
	t.Setenv("NEXUS_IDENTITY", "")
	t.Setenv("NEXUS_DAEMONS", "")

	repo := filepath.Join(root, "repo")
	sub := filepath.Join(repo, "sub", "dir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	writeCredFile(t, filepath.Join(repo, ".nexus", "config.yaml"), "daemon: http://10.0.0.5:8377/\nidentity: agent-a\n")
	writeCredFile(t, filepath.Join(repo, ".nexus", "identities", "agent-a"), "# comment\n\nnxk_alpha123\n")
	writeCredFile(t, filepath.Join(repo, ".nexus", "identities", "agent-b"), "token=nxk_beta456\n")
	writeCredFile(t, filepath.Join(xdg, "nexus", "identities", "agent-xdg"), "NEXUS_TOKEN=nxk_xdg789\n")

	// Default resolution picks config.yaml identity + daemon URL walking upward from sub.
	res, err := config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(default): %v", err)
	}
	if res.Token != "nxk_alpha123" || res.DaemonURL != "http://10.0.0.5:8377" || res.Identity != "agent-a" {
		t.Fatalf("unexpected default resolved = %+v", res)
	}
	if !slices.Equal(res.DaemonURLs, []string{"http://10.0.0.5:8377"}) {
		t.Fatalf("DaemonURLs = %v, want [http://10.0.0.5:8377]", res.DaemonURLs)
	}

	// Explicit identity picks agent-b.
	resB, err := config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub, Identity: "agent-b"})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(agent-b): %v", err)
	}
	if resB.Token != "nxk_beta456" {
		t.Fatalf("agent-b token = %q, want nxk_beta456", resB.Token)
	}

	// Fallback into XDG dir when identity exists only in XDG.
	resXDG, err := config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub, Identity: "agent-xdg"})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(agent-xdg): %v", err)
	}
	if resXDG.Token != "nxk_xdg789" {
		t.Fatalf("agent-xdg token = %q, want nxk_xdg789", resXDG.Token)
	}

	// Missing identity error lists available names without leaking key tokens.
	_, err = config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub, Identity: "missing"})
	if err == nil {
		t.Fatal("expected error for missing identity")
	}
	if strings.Contains(err.Error(), "nxk_") {
		t.Fatalf("error leaked secret token: %v", err)
	}
}

func TestResolveClientCredentials_DaemonsFailoverList(t *testing.T) {
	root := t.TempDir()
	xdg := filepath.Join(root, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("NEXUS_CREDENTIALS_FILE", "")
	t.Setenv("NEXUS_TOKEN_FILE", "")
	t.Setenv("NEXUS_TOKEN", "")
	t.Setenv("NEXUS_IDENTITY", "")
	t.Setenv("NEXUS_DAEMONS", "")

	repo := filepath.Join(root, "repo")
	sub := filepath.Join(repo, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	writeCredFile(t, filepath.Join(xdg, "nexus", "config.yaml"), "urls:\n  - http://10.0.1.1:8377/\n  - http://10.0.1.2:8377\n")
	writeCredFile(t, filepath.Join(repo, ".nexus", "config.yaml"), "identity: ci-agent\n")
	writeCredFile(t, filepath.Join(repo, ".nexus", "identities", "ci-agent"), "nxk_failover\n")

	// Workspace config with only identity: inherits urls: from XDG config.yaml.
	res, err := config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(inherit xdg urls): %v", err)
	}
	wantXDG := []string{"http://10.0.1.1:8377", "http://10.0.1.2:8377"}
	if !slices.Equal(res.DaemonURLs, wantXDG) || res.DaemonURL != wantXDG[0] {
		t.Fatalf("DaemonURLs = %v, DaemonURL = %q, want %v", res.DaemonURLs, res.DaemonURL, wantXDG)
	}

	// Workspace daemons: overrides XDG, normalizes whitespace/trailing slashes, and deduplicates.
	writeCredFile(t, filepath.Join(repo, ".nexus", "config.yaml"), `
identity: ci-agent
daemon: " http://10.0.2.1:8377/ "
daemons:
  - http://10.0.2.2:8377/
  - ""
  - http://10.0.2.1:8377
url: http://10.0.2.3:8377/
urls:
  - http://10.0.2.2:8377
  - http://10.0.2.4:8377
`)
	res, err = config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(workspace daemons): %v", err)
	}
	wantWS := []string{"http://10.0.2.1:8377", "http://10.0.2.2:8377", "http://10.0.2.3:8377", "http://10.0.2.4:8377"}
	if !slices.Equal(res.DaemonURLs, wantWS) || res.DaemonURL != wantWS[0] {
		t.Fatalf("workspace DaemonURLs = %v, DaemonURL = %q, want %v", res.DaemonURLs, res.DaemonURL, wantWS)
	}

	// NEXUS_DAEMONS overrides config.yaml.
	t.Setenv("NEXUS_DAEMONS", " https://node-a.example.net:8377/ , , https://node-b.example.net:8377 ")
	res, err = config.ResolveClientCredentials(config.DiscoveryOptions{StartDir: sub})
	if err != nil {
		t.Fatalf("ResolveClientCredentials(NEXUS_DAEMONS): %v", err)
	}
	wantEnv := []string{"https://node-a.example.net:8377", "https://node-b.example.net:8377"}
	if !slices.Equal(res.DaemonURLs, wantEnv) || res.DaemonURL != wantEnv[0] {
		t.Fatalf("NEXUS_DAEMONS = %v, DaemonURL = %q, want %v", res.DaemonURLs, res.DaemonURL, wantEnv)
	}
}

func TestSelectHealthyDaemon(t *testing.T) {
	ctx := context.Background()
	if got := config.SelectHealthyDaemon(ctx, nil, 100*time.Millisecond); got != "" {
		t.Fatalf("empty = %q, want empty", got)
	}

	closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	// Single URL skips probing even if unreachable.
	if got := config.SelectHealthyDaemon(ctx, []string{closedURL}, 100*time.Millisecond); got != closedURL {
		t.Fatalf("single url = %q, want %q", got, closedURL)
	}

	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthySrv.Close()

	// Closed primary fails over to healthy secondary.
	if got := config.SelectHealthyDaemon(ctx, []string{closedURL, healthySrv.URL}, 250*time.Millisecond); got != healthySrv.URL {
		t.Fatalf("closed primary failover = %q, want %q", got, healthySrv.URL)
	}

	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthySrv.Close()

	// 503 primary fails over to healthy secondary.
	if got := config.SelectHealthyDaemon(ctx, []string{unhealthySrv.URL, healthySrv.URL}, 250*time.Millisecond); got != healthySrv.URL {
		t.Fatalf("503 primary failover = %q, want %q", got, healthySrv.URL)
	}

	// Slow-but-healthy primary still wins priority over faster secondary.
	slowHealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			time.Sleep(40 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer slowHealthySrv.Close()
	if got := config.SelectHealthyDaemon(ctx, []string{slowHealthySrv.URL, healthySrv.URL}, 500*time.Millisecond); got != slowHealthySrv.URL {
		t.Fatalf("priority order = %q, want %q", got, slowHealthySrv.URL)
	}

	// Blackholed primary times out and fails over to secondary.
	blackholeSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer blackholeSrv.Close()
	if got := config.SelectHealthyDaemon(ctx, []string{blackholeSrv.URL, healthySrv.URL}, 120*time.Millisecond); got != healthySrv.URL {
		t.Fatalf("blackholed primary failover = %q, want %q", got, healthySrv.URL)
	}

	// Standalone daemon without /v1/health falls back to /health.
	vmOnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer vmOnlySrv.Close()
	if got := config.SelectHealthyDaemon(ctx, []string{closedURL, vmOnlySrv.URL}, 250*time.Millisecond); got != vmOnlySrv.URL {
		t.Fatalf("vm-only /health failover = %q, want %q", got, vmOnlySrv.URL)
	}

	// All daemons unhealthy falls back to urls[0].
	if got := config.SelectHealthyDaemon(ctx, []string{unhealthySrv.URL, closedURL}, 150*time.Millisecond); got != unhealthySrv.URL {
		t.Fatalf("all-down fallback = %q, want %q", got, unhealthySrv.URL)
	}
}
