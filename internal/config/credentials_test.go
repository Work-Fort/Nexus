// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
