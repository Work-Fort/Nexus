// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveSnapshotPath(t *testing.T) {
	s := &BtrfsStorage{basePath: "/drives"}
	got, err := s.driveSnapshotPath("drv", "snap")
	if err != nil || got != "/drives/.drive-snapshots/drv/snap" {
		t.Fatalf("path = %q, %v", got, err)
	}
	for _, ids := range [][2]string{{"", "s"}, {"d", ""}, {"..", "s"}, {"d", "../x"}, {"a/b", "s"}, {".hidden", "s"}} {
		if _, err := s.driveSnapshotPath(ids[0], ids[1]); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%q/%q: err = %v, want ErrValidation", ids[0], ids[1], err)
		}
	}
}

func TestNoopStorageRefusesDriveSnapshots(t *testing.T) {
	s, err := NewNoop(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, err := range map[string]error{
		"snapshot": s.SnapshotDrive(ctx, "v", "d", "s"),
		"delete":   s.DeleteDriveSnapshot(ctx, "d", "s"),
		"clone":    s.CloneFromDriveSnapshot(ctx, "d", "s", "v"),
	} {
		if !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
}

// On btrfs: a snapshot is read-only, outside the volume, survives the
// volume's deletion, and clones into a writable new volume.
func TestBtrfsDriveSnapshotLifecycle(t *testing.T) {
	dir := btrfsTestDir(t)
	s, err := NewBtrfs(dir)
	if err != nil {
		t.Skipf("btrfs storage: %v", err)
	}
	ctx := context.Background()
	if _, err := s.CreateVolume(ctx, "data", 0); err != nil {
		t.Skipf("create volume (needs btrfs privileges): %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "f"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SnapshotDrive(ctx, "data", "drv", "snap"); err != nil {
		t.Fatal(err)
	}
	snapFile := filepath.Join(dir, DriveSnapshotsDir, "drv", "snap", "f")
	if err := os.WriteFile(snapFile, []byte("x"), 0o600); err == nil {
		t.Fatal("drive snapshot is writable")
	}
	if err := s.DeleteVolume(ctx, "data"); err != nil {
		t.Fatal(err)
	}
	if err := s.CloneFromDriveSnapshot(ctx, "drv", "snap", "back"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "back", "f")); err != nil || string(b) != "v1" {
		t.Fatalf("restored data = %q, %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "back", "g"), []byte("w"), 0o600); err != nil {
		t.Fatalf("restored volume not writable: %v", err)
	}
	if err := s.DeleteDriveSnapshot(ctx, "drv", "snap"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDriveSnapshot(ctx, "drv", "snap"); err != nil {
		t.Fatalf("deleting a missing snapshot: %v", err)
	}
	_ = s.DeleteVolume(ctx, "back")
}
