// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// fakeDeleteHelper returns a nexus-btrfs stand-in that logs its arguments.
// "delete <path>" removes path (or exits 1 when fail is set); "send" writes a
// few bytes.
func fakeDeleteHelper(t *testing.T, fail bool) (helper, log string) {
	t.Helper()
	dir := t.TempDir()
	helper, log = filepath.Join(dir, "nexus-btrfs"), filepath.Join(dir, "log")
	code := 0
	if fail {
		code = 1
	}
	script := fmt.Sprintf(`#!/bin/sh
echo "$@" >> %[1]q
case "$1" in
delete) [ %[2]d = 0 ] || { echo "destroy subvolume: device busy" >&2; exit 1; }; rm -rf "$2" ;;
send) printf stream ;;
*) exit 2 ;;
esac
`, log, code)
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return helper, log
}

func helperCalls(t *testing.T, log string) []string {
	t.Helper()
	b, err := os.ReadFile(log)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// fakeDestroy makes the daemon's own destroy fail with errno for existing
// paths (fs.ErrNotExist for missing ones) and refuses the file-by-file
// fallback, which must not run while a helper is configured.
func fakeDestroy(t *testing.T, errno error) {
	t.Helper()
	origDestroy, origDelete, origSnap := destroySubvolume, deleteSubvolume, createSnapshot
	t.Cleanup(func() { destroySubvolume, deleteSubvolume, createSnapshot = origDestroy, origDelete, origSnap })
	destroySubvolume = func(path string) error {
		if _, err := os.Lstat(path); err != nil {
			return fmt.Errorf("btrfs: destroy %s: %w", path, err)
		}
		return fmt.Errorf("btrfs: destroy %s: snap destroy: %w", path, errno)
	}
	deleteSubvolume = func(path string) error {
		t.Errorf("file-by-file removal of %s with a helper configured", path)
		return errors.New("unexpected")
	}
	createSnapshot = func(_, dest string, _ bool) error { return os.Mkdir(dest, 0o755) }
}

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func gone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s still exists (%v)", path, err)
	}
}

func TestHelperDeleteOnPermissionErrors(t *testing.T) {
	ctx := context.Background()
	for _, errno := range []error{unix.EPERM, unix.EACCES} {
		t.Run(errno.Error(), func(t *testing.T) {
			fakeDestroy(t, errno)
			base := t.TempDir()
			helper, log := fakeDeleteHelper(t, false)
			s := &BtrfsStorage{basePath: base, btrfsHelper: helper}
			vol := filepath.Join(base, "vol")
			volSnap := filepath.Join(base, ".snapshots", "snap")
			driveSnap := filepath.Join(base, DriveSnapshotsDir, "drv", "s1")
			mkdirs(t, vol, volSnap, driveSnap)

			if err := s.DeleteVolume(ctx, "vol"); err != nil {
				t.Errorf("DeleteVolume: %v", err)
			}
			gone(t, vol)
			if err := s.DeleteVolumeSnapshot(ctx, "snap"); err != nil {
				t.Errorf("DeleteVolumeSnapshot: %v", err)
			}
			gone(t, volSnap)
			if err := s.DeleteDriveSnapshot(ctx, "drv", "s1"); err != nil {
				t.Errorf("DeleteDriveSnapshot: %v", err)
			}
			gone(t, driveSnap)
			want := []string{"delete " + vol, "delete " + volSnap, "delete " + driveSnap}
			if got := helperCalls(t, log); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("helper calls = %q, want %q", got, want)
			}
		})
	}
}

// Already-missing subvolumes count as deleted and never reach the helper.
func TestHelperDeleteMissingIsIdempotent(t *testing.T) {
	ctx := context.Background()
	fakeDestroy(t, unix.EPERM)
	helper, log := fakeDeleteHelper(t, false)
	s := &BtrfsStorage{basePath: t.TempDir(), btrfsHelper: helper}
	if err := s.DeleteVolume(ctx, "vol"); err != nil {
		t.Errorf("DeleteVolume: %v", err)
	}
	if err := s.DeleteVolumeSnapshot(ctx, "snap"); err != nil {
		t.Errorf("DeleteVolumeSnapshot: %v", err)
	}
	if err := s.DeleteDriveSnapshot(ctx, "drv", "s1"); err != nil {
		t.Errorf("DeleteDriveSnapshot: %v", err)
	}
	if got := helperCalls(t, log); len(got) != 0 {
		t.Errorf("helper calls = %q, want none", got)
	}
}

// Other failures (a busy or nested subvolume) are returned as they are; the
// helper would fail the same way.
func TestHelperDeleteNotForOtherErrors(t *testing.T) {
	fakeDestroy(t, unix.EBUSY)
	base := t.TempDir()
	helper, log := fakeDeleteHelper(t, false)
	mkdirs(t, filepath.Join(base, "vol"))
	err := (&BtrfsStorage{basePath: base, btrfsHelper: helper}).DeleteVolume(context.Background(), "vol")
	if !errors.Is(err, unix.EBUSY) {
		t.Errorf("err = %v, want EBUSY", err)
	}
	if got := helperCalls(t, log); len(got) != 0 {
		t.Errorf("helper calls = %q, want none", got)
	}
}

// When the helper fails too, the volume is whole and its quota limit is put
// back.
func TestHelperDeleteFailureRestoresQuota(t *testing.T) {
	const limit = 10 << 30
	fakeDestroy(t, unix.EPERM)
	origUsage := quotaUsage
	t.Cleanup(func() { quotaUsage = origUsage })
	quotaUsage = func(string) (btrfs.QuotaUsage, error) {
		return btrfs.QuotaUsage{Referenced: limit, MaxReferenced: limit}, nil
	}
	base := t.TempDir()
	vol := filepath.Join(base, "vol")
	mkdirs(t, vol)
	if err := os.WriteFile(filepath.Join(vol, "data"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	quotaLog := filepath.Join(t.TempDir(), "quota")
	quota := filepath.Join(t.TempDir(), "nexus-quota")
	if err := os.WriteFile(quota, []byte("#!/bin/sh\necho \"$@\" >> "+quotaLog+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	helper, log := fakeDeleteHelper(t, true)

	err := (&BtrfsStorage{basePath: base, quotaHelper: quota, btrfsHelper: helper}).DeleteVolume(context.Background(), "vol")
	if err == nil || !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "device busy") {
		t.Errorf("err = %v, want the destroy and helper errors", err)
	}
	if got := helperCalls(t, log); len(got) != 1 || got[0] != "delete "+vol {
		t.Errorf("helper calls = %q", got)
	}
	if b, err := os.ReadFile(filepath.Join(vol, "data")); err != nil || string(b) != "keep" {
		t.Errorf("volume contents: %q, %v", b, err)
	}
	got, _ := os.ReadFile(quotaLog)
	if want := fmt.Sprintf("clear-limit %[1]s\nset-limit %[1]s %d\n", vol, limit); string(got) != want {
		t.Errorf("quota calls = %q, want %q", got, want)
	}
}

func TestHelperDeleteRestoreAndRollback(t *testing.T) {
	ctx := context.Background()
	fakeDestroy(t, unix.EPERM)
	base := t.TempDir()
	helper, log := fakeDeleteHelper(t, false)
	s := &BtrfsStorage{basePath: base, btrfsHelper: helper}
	vol := filepath.Join(base, "vol")
	mkdirs(t, filepath.Join(vol, "old"), filepath.Join(base, ".snapshots", "snap"),
		filepath.Join(base, DriveSnapshotsDir, "drv", "s1"))

	if err := s.RestoreVolume(ctx, "snap", "vol"); err != nil {
		t.Fatalf("RestoreVolume: %v", err)
	}
	gone(t, filepath.Join(vol, "old"))
	mkdirs(t, filepath.Join(vol, "old"))
	if err := s.RollbackFromDriveSnapshot(ctx, "drv", "s1", "vol"); err != nil {
		t.Fatalf("RollbackFromDriveSnapshot: %v", err)
	}
	gone(t, filepath.Join(vol, "old"))
	want := []string{"delete " + vol, "delete " + vol}
	if got := helperCalls(t, log); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("helper calls = %q, want %q", got, want)
	}
}

// The export snapshot is removed through the helper after sending.
func TestHelperDeleteSendVolumeCleanup(t *testing.T) {
	fakeDestroy(t, unix.EPERM)
	base := t.TempDir()
	helper, log := fakeDeleteHelper(t, false)
	mkdirs(t, filepath.Join(base, "vol"))
	var out bytes.Buffer
	if err := (&BtrfsStorage{basePath: base, btrfsHelper: helper}).SendVolume(context.Background(), "vol", &out); err != nil {
		t.Fatalf("SendVolume: %v", err)
	}
	snap := filepath.Join(base, "vol.export-snap")
	gone(t, snap)
	want := []string{"send " + snap, "delete " + snap}
	if got := helperCalls(t, log); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("helper calls = %q, want %q", got, want)
	}
}

func TestHelperDeleteLiveReplicationSnapshot(t *testing.T) {
	fakeDestroy(t, unix.EPERM)
	helper, log := fakeDeleteHelper(t, false)
	snap := filepath.Join(t.TempDir(), "snap")
	mkdirs(t, snap)
	if err := (&LiveBtrfsStreamRunner{BtrfsHelper: helper}).DeleteSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	gone(t, snap)
	if got := helperCalls(t, log); len(got) != 1 || got[0] != "delete "+snap {
		t.Errorf("helper calls = %q", got)
	}
}

// Without the helper the existing removal (with its file-by-file fallback)
// runs unchanged.
func TestNoHelperUsesDeleteSubvolume(t *testing.T) {
	origDestroy, origDelete := destroySubvolume, deleteSubvolume
	t.Cleanup(func() { destroySubvolume, deleteSubvolume = origDestroy, origDelete })
	destroySubvolume = func(string) error { t.Error("destroy without helper"); return nil }
	var deleted []string
	deleteSubvolume = func(p string) error { deleted = append(deleted, p); return nil }
	base := t.TempDir()
	if err := (&BtrfsStorage{basePath: base}).DeleteVolumeSnapshot(context.Background(), "snap"); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(base, ".snapshots", "snap"); len(deleted) != 1 || deleted[0] != want {
		t.Errorf("deleted = %q", deleted)
	}
}
