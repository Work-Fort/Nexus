// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// volumeWithLockedDir makes "<dir>/vol" holding a file and a 0700 directory
// the test can't read (mode 000), like a service's private data directory.
func volumeWithLockedDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	locked := filepath.Join(vol, "17")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "f"), make([]byte, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) }) //nolint:errcheck // let TempDir clean up
	return dir
}

// With quotas on, the qgroup's referenced bytes are the reading: the volume is
// not walked, so an unreadable directory inside it doesn't matter.
func TestMeasureVolumeUsageQgroup(t *testing.T) {
	dir := volumeWithLockedDir(t)
	orig := quotaUsage
	t.Cleanup(func() { quotaUsage = orig })
	var asked string
	quotaUsage = func(p string) (btrfs.QuotaUsage, error) {
		asked = p
		return btrfs.QuotaUsage{Referenced: 123456}, nil
	}
	got, err := (&BtrfsStorage{basePath: dir}).MeasureVolumeUsage(context.Background(), "vol")
	if err != nil {
		t.Fatal(err)
	}
	if got != 123456 || asked != filepath.Join(dir, "vol") {
		t.Fatalf("usage = %d from %q", got, asked)
	}
}

// With quotas off it walks the volume, and an unreadable directory is an
// error, never a smaller count.
func TestMeasureVolumeUsageNoQuotaWalks(t *testing.T) {
	orig := quotaUsage
	t.Cleanup(func() { quotaUsage = orig })
	quotaUsage = func(string) (btrfs.QuotaUsage, error) { return btrfs.QuotaUsage{}, btrfs.ErrQuotaNotEnabled }

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vol"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vol", "f"), make([]byte, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := (&BtrfsStorage{basePath: dir}).MeasureVolumeUsage(context.Background(), "vol")
	if err != nil || got == 0 {
		t.Fatalf("walked usage = %d, %v", got, err)
	}

	locked := volumeWithLockedDir(t)
	if _, err := (&BtrfsStorage{basePath: locked}).MeasureVolumeUsage(context.Background(), "vol"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("err = %v, want permission denied", err)
	}
}

// Any other qgroup read failure is an error too, not a walk.
func TestMeasureVolumeUsageQgroupError(t *testing.T) {
	orig := quotaUsage
	t.Cleanup(func() { quotaUsage = orig })
	boom := errors.New("read referenced")
	quotaUsage = func(string) (btrfs.QuotaUsage, error) { return btrfs.QuotaUsage{}, boom }
	if _, err := (&BtrfsStorage{basePath: t.TempDir()}).MeasureVolumeUsage(context.Background(), "vol"); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

// The receive-time limit check still walks the volume's files, whatever the
// qgroup reading says.
func TestReceiveLimitCheckStillWalks(t *testing.T) {
	orig := quotaUsage
	t.Cleanup(func() { quotaUsage = orig })
	quotaUsage = func(string) (btrfs.QuotaUsage, error) { return btrfs.QuotaUsage{Referenced: 1}, nil }

	vol := filepath.Join(t.TempDir(), "vol")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "f"), make([]byte, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkUsage(vol, 4096); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("checkUsage = %v, want over the limit", err)
	}
}

// QuotaInconsistent reads the drives filesystem's flag; quotas off match the
// domain's ErrQuotaNotEnabled.
func TestBtrfsQuotaInconsistent(t *testing.T) {
	orig := quotaInconsistent
	t.Cleanup(func() { quotaInconsistent = orig })
	dir := t.TempDir()
	var asked string
	quotaInconsistent = func(p string) (bool, error) { asked = p; return true, nil }
	s := &BtrfsStorage{basePath: dir}
	if bad, err := s.QuotaInconsistent(context.Background()); err != nil || !bad || asked != dir {
		t.Fatalf("inconsistent: %v, %v from %q", bad, err, asked)
	}
	quotaInconsistent = func(string) (bool, error) { return false, btrfs.ErrQuotaNotEnabled }
	if _, err := s.QuotaInconsistent(context.Background()); !errors.Is(err, domain.ErrQuotaNotEnabled) || !errors.Is(err, btrfs.ErrQuotaNotEnabled) {
		t.Fatalf("quotas off: %v", err)
	}
}
