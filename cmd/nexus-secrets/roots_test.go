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
