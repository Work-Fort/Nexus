// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// These run on any filesystem: the kernel operations are faked and the
// "subvolume" is a plain directory.

type fakeDelete struct {
	results  []error // of successive destroy calls
	readOnly bool
	setErr   error
	calls    []string
}

func (f *fakeDelete) ops() deleteOps {
	return deleteOps{
		isSubvolume: func(string) (bool, error) { return true, nil },
		snapDestroy: func(parent, name string) error {
			f.calls = append(f.calls, "destroy "+filepath.Join(parent, name))
			err := f.results[0]
			f.results = f.results[1:]
			return err
		},
		getReadOnly: func(string) (bool, error) {
			f.calls = append(f.calls, "getro")
			return f.readOnly, nil
		},
		setReadOnly: func(_ string, ro bool) error {
			f.calls = append(f.calls, map[bool]string{true: "ro", false: "rw"}[ro])
			if f.setErr == nil {
				f.readOnly = ro
			}
			return f.setErr
		},
	}
}

// fakeSubvolume makes a directory holding one file.
func fakeSubvolume(t *testing.T) (path, file string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "sub")
	file = filepath.Join(path, "dir", "file")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, file
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestDeleteSubvolumeDestroy(t *testing.T) {
	path, file := fakeSubvolume(t)
	f := &fakeDelete{results: []error{nil}}
	if err := deleteSubvolume(path+"//", f.ops()); err != nil {
		t.Fatal(err)
	}
	// The fake destroy removes nothing, so an untouched file shows the VFS
	// path never ran.
	if want := []string{"destroy " + path}; !slices.Equal(f.calls, want) || !exists(file) {
		t.Errorf("calls = %q, file exists = %v; want only the destroy", f.calls, exists(file))
	}
}

func TestDeleteSubvolumeFallsBack(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EPERM, unix.ENOTTY, unix.EOPNOTSUPP} {
		path, _ := fakeSubvolume(t)
		f := &fakeDelete{results: []error{errno}, readOnly: true}
		if err := deleteSubvolume(path, f.ops()); err != nil {
			t.Fatalf("%v: %v", errno, err)
		}
		if exists(path) || f.readOnly {
			t.Errorf("%v: exists = %v, read-only = %v", errno, exists(path), f.readOnly)
		}
	}
}

func TestDeleteSubvolumeFallbackFailure(t *testing.T) {
	path, file := fakeSubvolume(t)
	setErr := errors.New("set flags failed")
	f := &fakeDelete{results: []error{unix.EPERM}, readOnly: true, setErr: setErr}
	err := deleteSubvolume(path, f.ops())
	if !errors.Is(err, unix.EPERM) || !errors.Is(err, os.ErrPermission) || !errors.Is(err, setErr) {
		t.Errorf("err = %v, want both the destroy and removal errors", err)
	}
	if !exists(file) {
		t.Error("contents removed")
	}
}

func TestDeleteSubvolumeFailsWithoutRemoving(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EACCES, unix.EBUSY, unix.ENOTEMPTY, unix.EIO} {
		path, file := fakeSubvolume(t)
		f := &fakeDelete{results: []error{errno}}
		if err := deleteSubvolume(path, f.ops()); !errors.Is(err, errno) {
			t.Fatalf("err = %v, want %v", err, errno)
		}
		if !exists(file) || len(f.calls) != 1 {
			t.Errorf("%v: file exists = %v, calls = %q", errno, exists(file), f.calls)
		}
	}
}

func TestDeleteSubvolumeReadOnly(t *testing.T) {
	path, file := fakeSubvolume(t)
	destroy := "destroy " + path

	f := &fakeDelete{results: []error{unix.EROFS, nil}, readOnly: true}
	if err := deleteSubvolume(path, f.ops()); err != nil {
		t.Fatal(err)
	}
	if want := []string{destroy, "getro", "rw", destroy}; !slices.Equal(f.calls, want) {
		t.Errorf("calls = %q, want %q", f.calls, want)
	}

	// A snapshot that stays must stay read-only.
	for _, errno := range []unix.Errno{unix.EACCES, unix.EBUSY} {
		f = &fakeDelete{results: []error{unix.EROFS, errno}, readOnly: true}
		if err := deleteSubvolume(path, f.ops()); !errors.Is(err, errno) {
			t.Fatalf("err = %v, want %v", err, errno)
		}
		if !f.readOnly || !exists(file) {
			t.Errorf("%v: read-only = %v, file exists = %v", errno, f.readOnly, exists(file))
		}
	}

	// EROFS from a read-only mount: the subvolume has no flag to clear.
	f = &fakeDelete{results: []error{unix.EROFS}}
	if err := deleteSubvolume(path, f.ops()); !errors.Is(err, unix.EROFS) {
		t.Fatalf("err = %v, want EROFS", err)
	}
	if want := []string{destroy, "getro"}; !slices.Equal(f.calls, want) || !exists(file) {
		t.Errorf("calls = %q, file exists = %v", f.calls, exists(file))
	}
}

func TestDeleteSubvolumeMissing(t *testing.T) {
	err := DeleteSubvolume(filepath.Join(t.TempDir(), "none"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want os.ErrNotExist", err)
	}
}

func TestSnapDestroyRejectsNames(t *testing.T) {
	dir := t.TempDir()
	if err := snapDestroy(dir, strings.Repeat("a", 4088)); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("long name: err = %v, want ErrNameTooLong", err)
	}
	for _, name := range []string{"", ".", "..", "a/b"} {
		if err := snapDestroy(dir, name); !errors.Is(err, unix.EINVAL) {
			t.Errorf("name %q: err = %v, want EINVAL", name, err)
		}
	}
}

// A tree with a read-only directory, like Go's module cache, is removed: the
// caller owns the directory, so it gets u+w.
func TestRemoveTreeReadOnlyDirectories(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub")
	mod := filepath.Join(path, "go", "pkg", "mod", "example.com", "m@v1")
	if err := os.MkdirAll(mod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module m\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	// A directory that can't even be listed, and a symlink out of the tree
	// that must not be followed.
	locked := filepath.Join(path, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(mod, "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{mod, filepath.Dir(mod), filepath.Join(path, "go", "pkg", "mod")} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // in case the removal failed
		filepath.WalkDir(path, func(p string, d os.DirEntry, _ error) error { //nolint:errcheck
			if d != nil && d.IsDir() {
				os.Chmod(p, 0o755) //nolint:errcheck
			}
			return nil
		})
		os.Chmod(locked, 0o755) //nolint:errcheck
	})

	f := &fakeDelete{results: []error{unix.EPERM}}
	if err := deleteSubvolume(path, f.ops()); err != nil {
		t.Fatal(err)
	}
	if exists(path) {
		t.Error("tree not removed")
	}
	if !exists(keep) {
		t.Error("followed a symlink out of the tree")
	}
}

// removeTree reports the entry it could not remove.
func TestRemoveTreeReportsFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may remove anything")
	}
	parent := t.TempDir()
	path := filepath.Join(parent, "sub")
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	// The tree's own entries go; the rmdir of path needs a writable parent,
	// which removeTree never changes.
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o755) }) //nolint:errcheck
	f := &fakeDelete{results: []error{unix.EPERM}}
	err := deleteSubvolume(path, f.ops())
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "rmdir") {
		t.Errorf("err = %v, want the rmdir permission error", err)
	}
	if fi, _ := os.Stat(parent); fi.Mode().Perm() != 0o555 {
		t.Errorf("parent mode changed to %v", fi.Mode().Perm())
	}
}
