// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func TestRunKeyGenerateAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var out bytes.Buffer
	if err := runKeyGenerate("agent-builder", "", false, true, &out); err != nil {
		t.Fatalf("runKeyGenerate: %v", err)
	}

	var genResp struct {
		Identity string `json:"identity"`
		SHA256   string `json:"sha256"`
		Path     string `json:"path"`
		Prefix   string `json:"prefix"`
	}
	if err := json.Unmarshal(out.Bytes(), &genResp); err != nil {
		t.Fatalf("decode generate JSON: %v (%q)", err, out.String())
	}
	wantPath := filepath.Join(".nexus", "identities", "agent-builder")
	if genResp.Identity != "agent-builder" || genResp.Path != wantPath || genResp.Prefix != auth.KeyPrefix {
		t.Fatalf("unexpected generate response: %+v", genResp)
	}

	raw, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("read generated key file: %v", err)
	}
	tok := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(tok, auth.KeyPrefix) {
		t.Fatalf("generated token %q missing %s prefix", tok, auth.KeyPrefix)
	}
	if strings.Contains(out.String(), tok) {
		t.Fatal("generate output leaked raw nxk_ token")
	}
	info, err := os.Stat(wantPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 0600 (err=%v)", info.Mode().Perm(), err)
	}
	if genResp.SHA256 != auth.HashAPIKey(tok) {
		t.Fatalf("sha256 mismatch: got %q want %q", genResp.SHA256, auth.HashAPIKey(tok))
	}

	// Refuses overwrite without --force.
	if err := runKeyGenerate("agent-builder", "", false, false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error overwriting existing key without --force")
	}

	// Fingerprint returns exact hash without exposing raw secret.
	var fpOut bytes.Buffer
	if err := runKeyFingerprint("", "agent-builder", false, &fpOut); err != nil {
		t.Fatalf("runKeyFingerprint: %v", err)
	}
	if strings.TrimSpace(fpOut.String()) != genResp.SHA256 {
		t.Fatalf("fingerprint = %q, want %q", fpOut.String(), genResp.SHA256)
	}
	if strings.Contains(fpOut.String(), tok) {
		t.Fatal("fingerprint output leaked raw token")
	}

	// Overwrite with --force writes a new key.
	var forceOut bytes.Buffer
	if err := runKeyGenerate("agent-builder", "", true, false, &forceOut); err != nil {
		t.Fatalf("runKeyGenerate --force: %v", err)
	}
	raw2, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw2)) == tok {
		t.Fatal("expected --force to generate a fresh key")
	}
}
