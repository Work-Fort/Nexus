// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// fakeOps records destroys and treats every directory as a subvolume on the
// parent's mount.
type fakeOps struct {
	destroyed  []string
	destroyErr error
	ro         bool
	roWrites   []bool
}

func (f *fakeOps) ops() deleteOps {
	return deleteOps{
		isSubvolume: func(int, *unix.Stat_t) (bool, error) { return true, nil },
		mountID:     func(int) (uint64, error) { return 1, nil },
		readOnly:    func(int) (bool, error) { return f.ro, nil },
		setReadOnly: func(_ int, ro bool) error { f.roWrites = append(f.roWrites, ro); f.ro = ro; return nil },
		destroy: func(fd int, name string) error {
			if f.destroyErr != nil {
				return f.destroyErr
			}
			f.destroyed = append(f.destroyed, name)
			return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
		},
	}
}

func TestDeleteRefuses(t *testing.T) {
	r, root, outside := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	escape := filepath.Join(root, "drives", "escape")
	before := openFds(t)
	for name, path := range map[string]string{
		"storage root":       root,
		"outside":            outside,
		"symlink":            escape,
		"through symlink":    filepath.Join(escape, "x"),
		"dotdot":             root + "/../home",
		"relative":           "drives/snap",
		"trailing slash":     snap + "/",
		"missing":            filepath.Join(root, "drives", "nope"),
		"regular file":       filepath.Join(root, "file"),
		"filesystem root":    "/",
		"parent of the root": filepath.Dir(root),
	} {
		f := &fakeOps{}
		if name == "regular file" {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := deleteSubvolume(r, path, f.ops()); err == nil {
			t.Errorf("%s: want refusal", name)
		}
		if len(f.destroyed) != 0 {
			t.Errorf("%s: destroyed %v", name, f.destroyed)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("outside directory: %v", err)
	}
	if after := openFds(t); after != before {
		t.Errorf("open fds: %d before, %d after refusals", before, after)
	}
}

func TestDeleteArgs(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	for name, args := range map[string][]string{
		"no path":    {},
		"extra args": {snap, snap},
	} {
		if err := runDelete(r, args); err == nil {
			t.Errorf("%s: want usage error", name)
		}
	}
	if _, err := os.Stat(snap); err != nil {
		t.Errorf("snap: %v", err)
	}
	// delete never reaches the exec path's argument builder.
	if _, _, err := buildArgs(r, []string{"delete", snap}); err == nil {
		t.Error("buildArgs delete: want refusal")
	}
}

// A plain directory is not a subvolume (its inode is not 256, or the
// filesystem is not btrfs) and is refused by the real check.
func TestDeleteRefusesNonSubvolume(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	ops := (&fakeOps{}).ops()
	ops.isSubvolume = btrfs.SubvolumeAtFd
	if err := deleteSubvolume(r, snap, ops); !errors.Is(err, btrfs.ErrNotSubvolume) {
		t.Errorf("err = %v, want ErrNotSubvolume", err)
	}
	if _, err := os.Stat(snap); err != nil {
		t.Errorf("snap: %v", err)
	}
}

func TestDeleteRefusesMountPoint(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	f := &fakeOps{}
	ops := f.ops()
	n := uint64(0)
	ops.mountID = func(int) (uint64, error) { n++; return n, nil }
	if err := deleteSubvolume(r, snap, ops); err == nil {
		t.Error("mount point: want refusal")
	}
	if len(f.destroyed) != 0 {
		t.Errorf("destroyed %v", f.destroyed)
	}
}

func TestDeleteDestroysByNameInParent(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	f := &fakeOps{}
	before := openFds(t)
	if err := deleteSubvolume(r, snap, f.ops()); err != nil {
		t.Fatal(err)
	}
	if len(f.destroyed) != 1 || f.destroyed[0] != "snap" {
		t.Errorf("destroyed = %v, want [snap]", f.destroyed)
	}
	if _, err := os.Lstat(snap); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("snap still there: %v", err)
	}
	if after := openFds(t); after != before {
		t.Errorf("open fds: %d before, %d after", before, after)
	}
}

// A read-only subvolume has its flag cleared for the destroy and set again
// when the destroy fails.
func TestDeleteReadOnly(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")

	f := &fakeOps{ro: true, destroyErr: unix.ENOTEMPTY}
	err := deleteSubvolume(r, snap, f.ops())
	if !errors.Is(err, unix.ENOTEMPTY) {
		t.Fatalf("err = %v, want ENOTEMPTY", err)
	}
	if len(f.roWrites) != 2 || f.roWrites[0] || !f.roWrites[1] || !f.ro {
		t.Errorf("read-only writes = %v, want [false true]", f.roWrites)
	}

	f = &fakeOps{ro: true}
	if err := deleteSubvolume(r, snap, f.ops()); err != nil {
		t.Fatal(err)
	}
	if len(f.roWrites) != 1 || f.roWrites[0] {
		t.Errorf("read-only writes = %v, want [false]", f.roWrites)
	}
}
