// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Needs no btrfs: the quota helper is a script and the subvolume removal is
// faked.
func TestDeleteVolumeLiftsQuotaFirst(t *testing.T) {
	dir := t.TempDir()
	vol := filepath.Join(dir, "full")
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	// The helper records its arguments and whether the volume still exists.
	argsFile := filepath.Join(t.TempDir(), "args")
	helper := filepath.Join(t.TempDir(), "nexus-quota")
	script := "#!/bin/sh\nif [ -d \"$2\" ]; then s=present; else s=gone; fi\necho \"$@ $s\" >> " + argsFile + "\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var deleted []string
	orig := deleteSubvolume
	t.Cleanup(func() { deleteSubvolume = orig })
	deleteSubvolume = func(path string) error {
		deleted = append(deleted, path)
		return os.Remove(path)
	}

	s := &BtrfsStorage{basePath: dir, quotaHelper: helper}
	if err := s.DeleteVolume(context.Background(), "full"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(argsFile)
	if want := "clear-limit " + vol + " present\n"; err != nil || string(got) != want {
		t.Errorf("helper calls = %q, %v; want %q (only this drive, before removal)", got, err, want)
	}
	if len(deleted) != 1 || deleted[0] != vol {
		t.Errorf("deleted = %q", deleted)
	}
}

// A failing helper doesn't stop the removal, and a failed removal is returned.
func TestDeleteVolumeErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "vol"), 0o755); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), "nexus-quota")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho no quota >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	removeErr := errors.New("disk quota exceeded")
	orig := deleteSubvolume
	t.Cleanup(func() { deleteSubvolume = orig })
	deleteSubvolume = func(string) error { return removeErr }

	s := &BtrfsStorage{basePath: dir, quotaHelper: helper}
	err := s.DeleteVolume(context.Background(), "vol")
	if !errors.Is(err, removeErr) || !strings.Contains(err.Error(), "vol") {
		t.Errorf("err = %v, want the removal error naming the volume", err)
	}

	// No helper: nothing to lift.
	deleteSubvolume = func(string) error { return nil }
	if err := (&BtrfsStorage{basePath: dir}).DeleteVolume(context.Background(), "vol"); err != nil {
		t.Error(err)
	}
}
