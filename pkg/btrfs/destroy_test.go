// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// DestroySubvolume never falls back to removing files: a refused destroy
// leaves every file in place and returns the kernel's error.
func TestDestroySubvolumeNoFallback(t *testing.T) {
	for _, errno := range []error{unix.EPERM, unix.EACCES, unix.ENOTTY} {
		path, file := fakeSubvolume(t)
		f := &fakeDelete{results: []error{errno}}
		err := destroySubvolume(path, f.ops())
		if !errors.Is(err, errno) {
			t.Errorf("%v: err = %v", errno, err)
		}
		if !exists(file) || !slices.Equal(f.calls, []string{"destroy " + path}) {
			t.Errorf("%v: calls = %q, file exists = %v", errno, f.calls, exists(file))
		}
	}
}

func TestDestroySubvolumeReadOnly(t *testing.T) {
	path, _ := fakeSubvolume(t)
	f := &fakeDelete{results: []error{unix.EROFS, nil}, readOnly: true}
	if err := destroySubvolume(path, f.ops()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"destroy " + path, "getro", "rw", "destroy " + path}; !slices.Equal(f.calls, want) {
		t.Errorf("calls = %q, want %q", f.calls, want)
	}

	// A failed second attempt puts the flag back.
	f = &fakeDelete{results: []error{unix.EROFS, unix.EPERM}, readOnly: true}
	if err := destroySubvolume(path, f.ops()); !errors.Is(err, unix.EPERM) {
		t.Fatalf("err = %v, want EPERM", err)
	}
	if !f.readOnly {
		t.Error("read-only flag not restored")
	}
}

func TestDestroySubvolumeRefusals(t *testing.T) {
	path, _ := fakeSubvolume(t)
	f := &fakeDelete{subvols: map[string]bool{path: false}}
	if err := destroySubvolume(path, f.ops()); !errors.Is(err, ErrNotSubvolume) {
		t.Errorf("plain directory: err = %v, want ErrNotSubvolume", err)
	}
	if err := destroySubvolume(filepath.Join(path, "missing"), (&fakeDelete{}).ops()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: err = %v, want ErrNotExist", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("calls = %q", f.calls)
	}
}
