// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func setupRoots(t *testing.T) (secrets, outside string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "nexus")
	secrets = filepath.Join(root, "secrets")
	outside = filepath.Join(base, "home")
	for _, d := range []string{filepath.Join(secrets, "vm1"), filepath.Join(outside, "vm1")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "vm1"), filepath.Join(secrets, "link")); err != nil {
		t.Fatal(err)
	}
	r, err := helperroots.LoadWith(helperroots.Options{UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	old := unmountFd
	roots = r
	t.Cleanup(func() { roots, unmountFd = nil, old })
	unmountFd = func(int) error { t.Error("unmounted"); return nil }
	return secrets, outside
}

func TestOpenDirWithinRoots(t *testing.T) {
	secrets, _ := setupRoots(t)
	parentFd, fd, _, _, err := openDir(filepath.Join(secrets, "vm1"))
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	_ = unix.Close(parentFd)
}

func TestMountAndUnmountRefuseOutsideRoots(t *testing.T) {
	secrets, outside := setupRoots(t)
	for name, dir := range map[string]string{
		"outside roots":     filepath.Join(outside, "vm1"),
		"through a symlink": filepath.Join(filepath.Dir(secrets), "escape", "vm1"),
		"symlink at target": filepath.Join(secrets, "link"),
		"dotdot":            secrets + "/../../home/vm1",
	} {
		// A mount on a non-root caller fails anyway; the refusal must come
		// first, before any mount, with no fd left open.
		err := mountCmd(dir, false, strings.NewReader(`{"files":[{"name":"a","content":"c2VjcmV0"}]}`))
		if err == nil || strings.Contains(err.Error(), "mount tmpfs") {
			t.Errorf("mount %s: err = %v, want refusal before mounting", name, err)
		}
		if err := unmountCmd(dir); err == nil {
			t.Errorf("unmount %s: want refusal", name)
		}
	}
}

func TestUnmountRefusesNonTmpfs(t *testing.T) {
	secrets, _ := setupRoots(t)
	if err := unmountCmd(filepath.Join(secrets, "vm1")); err == nil {
		t.Fatal("plain directory: want refusal")
	}
}

func TestOpenNewTmpfsRefusesWhatWasNotMounted(t *testing.T) {
	secrets, _ := setupRoots(t)
	parentFd, err := unix.Open(secrets, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(parentFd) }()
	var parent unix.Stat_t
	if err := unix.Fstat(parentFd, &parent); err != nil {
		t.Fatal(err)
	}
	// A mount that went elsewhere (the path now names a plain directory, or
	// a symlink) is refused, and nothing is unmounted by path.
	for _, name := range []string{"vm1", "link", "missing"} {
		if fd, err := openNewTmpfs(parentFd, name, &parent, uint32(os.Getuid())); err == nil {
			_ = unix.Close(fd)
			t.Errorf("%s: want refusal", name)
		}
	}
}

// stubMount makes mountCmd believe the tmpfs was mounted, handing it fakeRoot
// (a plain directory standing in for the new tmpfs) as the verified root. It
// returns a pointer to the fds unmountFd was called with.
func stubMount(t *testing.T, fakeRoot string, remountErr error) *[]int {
	t.Helper()
	oldMount, oldOpen, oldRemount := mountTmpfs, openTmpfs, remountReadOnly
	t.Cleanup(func() { mountTmpfs, openTmpfs, remountReadOnly = oldMount, oldOpen, oldRemount })
	mountTmpfs = func(int, uintptr, string) error { return nil }
	remountReadOnly = func(int, uintptr) error { return remountErr }
	openTmpfs = func(int, string, *unix.Stat_t, uint32) (int, error) {
		return unix.Open(fakeRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	var got []int
	unmountFd = func(fd int) error {
		// The fd must still be open and name the verified tmpfs root, not
		// whatever the target path names now.
		var st, want unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Errorf("unmountFd got a closed fd: %v", err)
		}
		if err := unix.Stat(fakeRoot, &want); err != nil {
			t.Fatal(err)
		}
		if st.Dev != want.Dev || st.Ino != want.Ino {
			t.Errorf("unmountFd got fd naming dev=%d ino=%d, want the verified tmpfs root", st.Dev, st.Ino)
		}
		got = append(got, fd)
		return nil
	}
	return &got
}

func TestMountPartialFailureUnmountsVerifiedFd(t *testing.T) {
	const input = `{"files":[{"name":"a","content":"c2VjcmV0"}]}`
	t.Run("write fails", func(t *testing.T) {
		secrets, outside := setupRoots(t)
		fakeRoot := t.TempDir()
		// An existing file makes the O_EXCL create in writeFile fail.
		if err := os.WriteFile(filepath.Join(fakeRoot, "a"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		calls := stubMount(t, fakeRoot, nil)
		err := mountCmd(filepath.Join(secrets, "vm1"), false, strings.NewReader(input))
		if err == nil {
			t.Fatal("want write failure")
		}
		if len(*calls) != 1 {
			t.Fatalf("unmountFd calls = %d, want 1", len(*calls))
		}
		assertUntouched(t, filepath.Join(secrets, "vm1"), filepath.Join(outside, "vm1"))
	})
	t.Run("after write fails", func(t *testing.T) {
		secrets, outside := setupRoots(t)
		fakeRoot := t.TempDir()
		// As non-root the chown to root fails; as root the remount does.
		calls := stubMount(t, fakeRoot, unix.EPERM)
		err := mountCmd(filepath.Join(secrets, "vm1"), false, strings.NewReader(input))
		if err == nil {
			t.Fatal("want failure after writing")
		}
		if len(*calls) != 1 {
			t.Fatalf("unmountFd calls = %d, want 1", len(*calls))
		}
		assertUntouched(t, filepath.Join(secrets, "vm1"), filepath.Join(outside, "vm1"))
	})
	t.Run("new tmpfs not verified", func(t *testing.T) {
		secrets, _ := setupRoots(t)
		calls := stubMount(t, t.TempDir(), nil)
		openTmpfs = func(int, string, *unix.Stat_t, uint32) (int, error) {
			return -1, os.ErrNotExist
		}
		if err := mountCmd(filepath.Join(secrets, "vm1"), false, strings.NewReader(input)); err == nil {
			t.Fatal("want failure")
		}
		// Nothing verified, so nothing is unmounted (never by path).
		if len(*calls) != 0 {
			t.Fatalf("unmountFd calls = %d, want 0", len(*calls))
		}
	})
}

// assertUntouched checks the mount target and a directory outside the roots
// were left empty: nothing was written through the path.
func assertUntouched(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		names, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != 0 {
			t.Errorf("%s: %d entries, want none", d, len(names))
		}
	}
}
