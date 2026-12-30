// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/pkg/btrfs"
	"golang.org/x/sys/unix"
)

// realQuotaStorage builds the real nexus-quota helper and returns a storage
// on btrfs with quotas on, using it. Like the other btrfs tests it skips
// off btrfs; it also needs root (the helper's CAP_SYS_ADMIN).
func realQuotaStorage(t *testing.T) (*BtrfsStorage, string) {
	t.Helper()
	requireBtrfs(t)
	if os.Geteuid() != 0 {
		t.Skip("nexus-quota needs CAP_SYS_ADMIN")
	}
	data := btrfsTestDir(t)
	t.Setenv("XDG_DATA_HOME", data) // an allowed root of the helper
	base := filepath.Join(data, "nexus", "drives")
	helper := filepath.Join(t.TempDir(), "nexus-quota")
	build := exec.Command("go", "build", "-o", helper, "github.com/Work-Fort/Nexus/cmd/nexus-quota")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build nexus-quota: %v\n%s", err, out)
	}
	s, err := NewBtrfsWithQuota(base, helper)
	if err != nil {
		t.Fatal(err)
	}
	return s, base
}

// requireQgroupsConsistent commits the running transaction and requires
// positive evidence (qgroups/inconsistent reads "0") that the qgroup
// numbers are consistent: a missing flag file fails.
func requireQgroupsConsistent(t *testing.T, path, step string) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	err = unix.Syncfs(fd)
	unix.Close(fd)
	if err != nil {
		t.Fatalf("%s: syncfs: %v", step, err)
	}
	if err := btrfs.RequireQgroupsConsistent(path); err != nil {
		t.Fatalf("%s: %v", step, err)
	}
}

// requireInGroup checks the subvolume at path is in exactly group q.
func requireInGroup(t *testing.T, s *BtrfsStorage, path, q, step string) {
	t.Helper()
	g, err := btrfs.ParseQgroupID(q)
	if err != nil {
		t.Fatal(err)
	}
	got, in, err := s.snapshotGroupMembership(context.Background(), path, g)
	if err != nil || !in || got != g {
		t.Fatalf("%s: %s in group %s = %v (%v)", step, path, q, in, err)
	}
}

// Every in-group snapshot path on a drive in its snapshot group keeps
// /sys/fs/btrfs/<fsid>/qgroups/inconsistent at 0 and keeps the copies in
// the group.
func TestBtrfsInGroupSnapshotPathsKeepQgroupsConsistent(t *testing.T) {
	s, base := realQuotaStorage(t)
	ctx := context.Background()
	if _, err := s.CreateVolume(ctx, "data", 64<<20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteVolume(context.Background(), "data") })
	if err := os.WriteFile(filepath.Join(base, "data", "f"), bytes.Repeat([]byte("v1"), 1<<19), 0o600); err != nil {
		t.Fatal(err)
	}
	q, err := s.EnsureSnapshotGroup(ctx, "data", "drv", 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(base, "data")
	requireInGroup(t, s, vol, q, "EnsureSnapshotGroup")
	requireQgroupsConsistent(t, vol, "EnsureSnapshotGroup")

	if err := s.SnapshotDrive(ctx, "data", "drv", "s1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteDriveSnapshot(context.Background(), "drv", "s1") })
	requireInGroup(t, s, filepath.Join(base, DriveSnapshotsDir, "drv", "s1"), q, "SnapshotDrive")
	requireQgroupsConsistent(t, vol, "SnapshotDrive")

	if err := s.SendVolume(ctx, "data", io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(vol + ".export-snap"); !os.IsNotExist(err) {
		t.Fatalf("export snapshot left behind: %v", err)
	}
	requireQgroupsConsistent(t, vol, "SendVolume")

	if err := os.WriteFile(filepath.Join(vol, "f"), []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.RollbackFromDriveSnapshot(ctx, "drv", "s1", "data"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(vol, "f")); err != nil || len(b) != 1<<20 {
		t.Fatalf("rolled back data: %d bytes, %v", len(b), err)
	}
	requireInGroup(t, s, vol, q, "RollbackFromDriveSnapshot")
	requireQgroupsConsistent(t, vol, "RollbackFromDriveSnapshot")

	if err := s.SnapshotVolume(ctx, "data", "data@v1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteVolumeSnapshot(context.Background(), "data@v1") })
	requireInGroup(t, s, filepath.Join(base, ".snapshots", "data@v1"), q, "SnapshotVolume")
	requireQgroupsConsistent(t, vol, "SnapshotVolume")

	if err := s.RestoreVolume(ctx, "data@v1", "data"); err != nil {
		t.Fatal(err)
	}
	requireInGroup(t, s, vol, q, "RestoreVolume")
	requireQgroupsConsistent(t, vol, "RestoreVolume")
}
