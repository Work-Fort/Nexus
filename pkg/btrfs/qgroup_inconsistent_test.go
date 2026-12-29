// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestQuotaInconsistentDir(t *testing.T) {
	root := t.TempDir()
	if _, err := quotaInconsistentDir(filepath.Join(root, "missing")); !errors.Is(err, ErrQuotaNotEnabled) {
		t.Fatalf("quotas off: err = %v", err)
	}
	dir := filepath.Join(root, "qgroups")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := quotaInconsistentDir(dir); err != nil || got {
		t.Fatalf("no flag file: %v, %v", got, err)
	}
	for _, c := range []struct {
		content string
		want    bool
		fail    bool
	}{{"0\n", false, false}, {"1\n", true, false}, {"2", true, false}, {"x\n", false, true}} {
		if err := os.WriteFile(filepath.Join(dir, "inconsistent"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := quotaInconsistentDir(dir)
		if (err != nil) != c.fail || got != c.want {
			t.Fatalf("%q: %v, %v", c.content, got, err)
		}
	}
}
