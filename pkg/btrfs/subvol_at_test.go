// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSubvolumeIDAtRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "plain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plain", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	fd := openDirFd(t, dir)
	for name, want := range map[string]error{
		"plain":    ErrNotSubvolume,
		"file":     ErrNotSubvolume,
		"link":     ErrNotSubvolume,
		"missing":  unix.ENOENT,
		"":         unix.EINVAL,
		".":        unix.EINVAL,
		"..":       unix.EINVAL,
		"plain/x":  unix.EINVAL,
		"../plain": unix.EINVAL,
		"a\x00b":   unix.EINVAL,
	} {
		if id, err := SubvolumeIDAt(fd, name); !errors.Is(err, want) {
			t.Errorf("%q: id %d, err = %v, want %v", name, id, err, want)
		}
	}
	// A real mount point: its parent directory must not answer for it.
	if _, err := SubvolumeIDAt(openDirFd(t, "/"), "proc"); !errors.Is(err, ErrMountPoint) {
		t.Errorf("mount point: err = %v, want ErrMountPoint", err)
	}
}

func TestCheckSubvolumeEntry(t *testing.T) {
	const mnt = unix.STATX_ATTR_MOUNT_ROOT
	for name, c := range map[string]struct {
		stx  unix.Statx_t
		want error
	}{
		"subvolume":           {unix.Statx_t{Mode: unix.S_IFDIR | 0o700, Uid: 999, Ino: 256, Attributes_mask: mnt}, nil},
		"symlink":             {unix.Statx_t{Mode: unix.S_IFLNK, Ino: 256, Attributes_mask: mnt}, ErrNotSubvolume},
		"file":                {unix.Statx_t{Mode: unix.S_IFREG, Ino: 256, Attributes_mask: mnt}, ErrNotSubvolume},
		"plain directory":     {unix.Statx_t{Mode: unix.S_IFDIR, Ino: 257, Attributes_mask: mnt}, ErrNotSubvolume},
		"mounted subvolume":   {unix.Statx_t{Mode: unix.S_IFDIR, Ino: 256, Attributes: mnt, Attributes_mask: mnt}, ErrMountPoint},
		"mount state unknown": {unix.Statx_t{Mode: unix.S_IFDIR, Ino: 256}, unix.EOPNOTSUPP},
	} {
		if err := checkSubvolumeEntry(&c.stx); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

// rootRef is a fake ROOT_REF item of subvolume 5.
type rootRef struct {
	id, dirIno uint64
	name       string
}

// searchRefs answers tree searches from refs (sorted by id), perCall items at
// a time.
func searchRefs(t *testing.T, refs []rootRef, perCall int, calls *int) func(*ioctlSearchArgs) error {
	return func(a *ioctlSearchArgs) error {
		*calls++
		if a.Key.TreeID != 1 || a.Key.MinObjectid != 5 || a.Key.MaxObjectid != 5 || a.Key.MinType != 156 || a.Key.MaxType != 156 {
			t.Errorf("search key = %+v", a.Key)
		}
		off, n := 0, 0
		for _, r := range refs {
			if r.id < a.Key.MinOffset || n == perCall {
				continue
			}
			h := a.Buf[off:]
			binary.LittleEndian.PutUint64(h[8:], 5)
			binary.LittleEndian.PutUint64(h[16:], r.id)
			binary.LittleEndian.PutUint32(h[24:], 156)
			binary.LittleEndian.PutUint32(h[28:], uint32(18+len(r.name)))
			d := h[searchHeaderSize:]
			binary.LittleEndian.PutUint64(d, r.dirIno)
			binary.LittleEndian.PutUint16(d[16:], uint16(len(r.name)))
			copy(d[18:], r.name)
			off += searchHeaderSize + 18 + len(r.name)
			n++
		}
		a.Key.NrItems = uint32(n)
		return nil
	}
}

func TestFindRootRef(t *testing.T) {
	refs := []rootRef{
		{300, 257, "agent"}, // the same name in another directory
		{301, 260, "agent-run2"},
		{302, 260, "agent"},
		{303, 260, "agent-run"},
		{304, 260, "other"},
	}
	for _, perCall := range []int{1, 2, 100} {
		for _, r := range refs {
			calls := 0
			id, err := findRootRef(5, r.dirIno, r.name, searchRefs(t, refs, perCall, &calls))
			if err != nil || id != r.id {
				t.Errorf("%d per call: %+v: id = %d, err = %v", perCall, r, id, err)
			}
		}
		calls := 0
		if id, err := findRootRef(5, 257, "other", searchRefs(t, refs, perCall, &calls)); !errors.Is(err, unix.ENOENT) {
			t.Errorf("%d per call: name of another directory: id = %d, err = %v", perCall, id, err)
		}
	}
	if _, err := findRootRef(5, 260, "agent", func(*ioctlSearchArgs) error { return unix.EPERM }); !errors.Is(err, unix.EPERM) {
		t.Errorf("search failure: err = %v", err)
	}
}

func TestParseRootRefTruncated(t *testing.T) {
	d := make([]byte, 20)
	binary.LittleEndian.PutUint16(d[16:], 3)
	for _, data := range [][]byte{nil, d[:17], d} {
		if _, _, err := parseRootRef(data); err == nil {
			t.Errorf("%d bytes: want an error", len(data))
		}
	}
}
