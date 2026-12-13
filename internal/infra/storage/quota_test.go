// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Needs no btrfs: setting a quota only runs the helper.
func TestSetVolumeQuota(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	helper := func(body string) string {
		path := filepath.Join(t.TempDir(), "nexus-quota")
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	record := helper(`echo "$@" >> ` + argsFile)
	ctx := context.Background()

	for _, s := range []*BtrfsStorage{{basePath: dir}, {basePath: dir, quotaHelper: record}} {
		size := uint64(0)
		if s.quotaHelper == "" {
			size = 1
		}
		if err := s.SetVolumeQuota(ctx, "vol", size); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(argsFile); !os.IsNotExist(err) {
		t.Fatalf("helper ran with no size or no helper: %v", err)
	}

	s := &BtrfsStorage{basePath: dir, quotaHelper: record}
	if err := s.SetVolumeQuota(ctx, "vol", 4096); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(argsFile)
	if want := "set-limit " + filepath.Join(dir, "vol") + " 4096\n"; err != nil || string(got) != want {
		t.Errorf("helper args = %q, %v; want %q", got, err, want)
	}

	s.quotaHelper = helper("echo nope >&2; exit 1")
	if err := s.SetVolumeQuota(ctx, "vol", 4096); err == nil {
		t.Error("failing helper: want an error")
	}
}
