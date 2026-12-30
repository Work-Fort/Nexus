// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileSink(t *testing.T) {
	ctx := context.Background()
	s := FileSink{Root: filepath.Join(t.TempDir(), "outputs")}
	sum := sha256.Sum256([]byte("archive"))
	digest := hex.EncodeToString(sum[:])
	if _, found, err := s.Lookup(ctx, "j1", "isolated/j1", digest); err != nil || found {
		t.Fatalf("empty lookup: %v %v", found, err)
	}
	if _, err := s.Upload(ctx, "j1", "isolated/j1", digest, strings.NewReader("other")); err == nil {
		t.Fatal("mismatched archive stored")
	}
	if left, _ := os.ReadDir(filepath.Join(s.Root, "j1")); len(left) != 0 {
		t.Fatalf("refused upload left %v", left)
	}
	r, err := s.Upload(ctx, "j1", "isolated/j1", digest, strings.NewReader("archive"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkReceipt(r, digest); err != nil || strings.Contains(r, s.Root) {
		t.Fatalf("receipt %s: %v", r, err)
	}
	if got, found, err := s.Lookup(ctx, "j1", "isolated/j1", digest); err != nil || !found || got != r {
		t.Fatalf("lookup: %q %v %v", got, found, err)
	}
	// A tampered archive is never reported as stored.
	if err := os.WriteFile(filepath.Join(s.Root, "j1", digest+".tar"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.Lookup(ctx, "j1", "isolated/j1", digest); err == nil || found {
		t.Fatalf("tampered lookup: %v %v", found, err)
	}
	if _, err := s.Upload(ctx, "../x", "k", digest, strings.NewReader("archive")); err == nil {
		t.Fatal("path traversal accepted")
	}
}
