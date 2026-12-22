// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// quarantineIn moves a volume aside intact under a quarantine name.
func TestQuarantineInMovesVolumeAside(t *testing.T) {
	dir := t.TempDir()
	vol := filepath.Join(dir, "data")
	if err := os.MkdirAll(vol, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "f"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst, err := quarantineIn(dir, "data")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(dst) != dir || !strings.HasPrefix(filepath.Base(dst), QuarantinePrefix+"data-") {
		t.Fatalf("quarantine path = %s", dst)
	}
	if _, err := os.Stat(vol); !os.IsNotExist(err) {
		t.Fatalf("volume still in place: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "f"))
	if err != nil || string(got) != "keep me" {
		t.Fatalf("quarantined data = %q, %v", got, err)
	}
	for _, bad := range []string{"", "../x", "a/b", ".receive-1"} {
		if _, err := quarantineIn(dir, bad); err == nil {
			t.Errorf("quarantined bad name %q", bad)
		}
	}
}
