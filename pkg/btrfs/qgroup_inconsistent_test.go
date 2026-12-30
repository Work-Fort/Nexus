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

func TestRequireQgroupsConsistentDir(t *testing.T) {
	root := t.TempDir()
	if err := requireQgroupsConsistentDir(filepath.Join(root, "missing")); !errors.Is(err, ErrQuotaNotEnabled) {
		t.Fatalf("quotas off: err = %v", err)
	}
	dir := filepath.Join(root, "qgroups")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// No flag file is no evidence: unlike QuotaInconsistent it fails.
	if err := requireQgroupsConsistentDir(dir); !errors.Is(err, ErrQgroupsUnverified) {
		t.Fatalf("no flag file: err = %v", err)
	}
	flag := filepath.Join(dir, "inconsistent")
	for _, c := range []struct {
		content string
		ok      bool
	}{{"0\n", true}, {"0", true}, {"1\n", false}, {"2", false}, {"", false}, {"x\n", false}, {"00", false}} {
		if err := os.WriteFile(flag, []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		err := requireQgroupsConsistentDir(dir)
		if c.ok && err != nil {
			t.Fatalf("%q: err = %v", c.content, err)
		}
		if !c.ok && !errors.Is(err, ErrQgroupsUnverified) {
			t.Fatalf("%q: err = %v, want ErrQgroupsUnverified", c.content, err)
		}
	}
	// Unreadable: a directory in place of the flag file fails the read.
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(flag, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := requireQgroupsConsistentDir(dir); !errors.Is(err, ErrQgroupsUnverified) {
		t.Fatalf("unreadable flag: err = %v", err)
	}
	// A qgroups path that can't be stat'ed is an error, not quotas off.
	if err := requireQgroupsConsistentDir(filepath.Join(flag, "\x00")); err == nil || errors.Is(err, ErrQuotaNotEnabled) {
		t.Fatalf("bad stat: err = %v", err)
	}
}
