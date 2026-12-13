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
