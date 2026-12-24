// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Deleting a volume or snapshot that is already gone on disk succeeds, so a
// drive whose data vanished can still be removed. Needs no btrfs: the real
// removal fails on the missing path before it touches the filesystem.
func TestDeleteMissingIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	helper := filepath.Join(t.TempDir(), "nexus-quota")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*BtrfsStorage{{basePath: dir}, {basePath: dir, quotaHelper: helper}} {
		if err := s.DeleteVolume(ctx, "gone"); err != nil {
			t.Errorf("DeleteVolume of a missing volume (helper %q): %v", s.quotaHelper, err)
		}
		if err := s.DeleteVolumeSnapshot(ctx, "gone"); err != nil {
			t.Errorf("DeleteVolumeSnapshot of a missing snapshot: %v", err)
		}
		if err := s.DeleteDriveSnapshot(ctx, "drv", "gone"); err != nil {
			t.Errorf("DeleteDriveSnapshot of a missing snapshot: %v", err)
		}
	}
}

// A drive snapshot removed between the existence check and the removal is
// still deleted.
func TestDeleteDriveSnapshotVanishesDuringDelete(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, DriveSnapshotsDir, "drv", "snap")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	orig := deleteSubvolume
	t.Cleanup(func() { deleteSubvolume = orig })
	deleteSubvolume = func(path string) error {
		os.Remove(path) //nolint:errcheck // simulate a concurrent removal
		return fmt.Errorf("btrfs: delete %s: %w", path, fs.ErrNotExist)
	}
	s := &BtrfsStorage{basePath: dir}
	if err := s.DeleteDriveSnapshot(context.Background(), "drv", "snap"); err != nil {
		t.Errorf("DeleteDriveSnapshot = %v, want nil", err)
	}
}
