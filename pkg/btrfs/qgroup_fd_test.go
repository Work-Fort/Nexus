// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestValidateSnapshotName(t *testing.T) {
	if err := ValidateSnapshotName("snap-1"); err != nil {
		t.Fatalf("snap-1: %v", err)
	}
	for _, n := range []string{"", ".", "..", "a/b", "/a", "a\x00b", strings.Repeat("x", subvolNameMax+1)} {
		if err := ValidateSnapshotName(n); !errors.Is(err, ErrInvalidSnapshotName) {
			t.Errorf("%q: err = %v, want ErrInvalidSnapshotName", n, err)
		}
	}
}

func TestClassifyMembership(t *testing.T) {
	g := QgroupID(1, 42)
	other := QgroupID(1, 43)
	l2 := QgroupID(2, 1)
	for _, tc := range []struct {
		name     string
		parents  []uint64
		expected uint64
		want     Membership
		group    uint64
		err      bool
	}{
		{"none", nil, g, MemberNone, 0, false},
		{"level-2 only", []uint64{l2}, g, MemberNone, 0, false},
		{"expected", []uint64{g}, g, MemberExpected, g, false},
		{"expected and level-2", []uint64{l2, g}, g, MemberExpected, g, false},
		{"any single", []uint64{other}, 0, MemberExpected, other, false},
		{"mismatched", []uint64{other}, g, 0, 0, true},
		{"multiple", []uint64{g, other}, g, 0, 0, true},
		{"multiple any", []uint64{g, other}, 0, 0, 0, true},
	} {
		m, grp, err := ClassifyMembership(tc.parents, tc.expected)
		if tc.err {
			if !errors.Is(err, ErrQgroupMembership) {
				t.Errorf("%s: err = %v, want ErrQgroupMembership", tc.name, err)
			}
			continue
		}
		if err != nil || m != tc.want || grp != tc.group {
			t.Errorf("%s: got %v %s %v", tc.name, m, FormatQgroupID(grp), err)
		}
	}
}

func searchItem(objectid, offset uint64, typ uint32, data int) []byte {
	b := make([]byte, searchHeaderSize+data)
	binary.LittleEndian.PutUint64(b[8:], objectid)
	binary.LittleEndian.PutUint64(b[16:], offset)
	binary.LittleEndian.PutUint32(b[24:], typ)
	binary.LittleEndian.PutUint32(b[28:], uint32(data))
	return b
}

func TestParseRelationItems(t *testing.T) {
	child := QgroupID(0, 300)
	var buf []byte
	buf = append(buf, searchItem(child, QgroupID(1, 5), qgroupRelationKeyType, 0)...)
	buf = append(buf, searchItem(child, QgroupID(1, 6), 245, 8)...) // another key type
	buf = append(buf, searchItem(QgroupID(0, 301), QgroupID(1, 7), qgroupRelationKeyType, 0)...)
	parents, last, err := parseRelationItems(buf, 3, child)
	if err != nil {
		t.Fatal(err)
	}
	if len(parents) != 1 || parents[0] != QgroupID(1, 5) || last != QgroupID(1, 7) {
		t.Fatalf("parents=%v last=%s", parents, FormatQgroupID(last))
	}
	if _, _, err := parseRelationItems(buf[:40], 2, child); err == nil {
		t.Fatal("truncated buffer accepted")
	}
	if _, _, err := parseRelationItems(searchItem(child, 1, qgroupRelationKeyType, 0)[:20], 1, child); err == nil {
		t.Fatal("truncated header accepted")
	}
}

func openDirFd(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// Descriptor and argument checks run before any ioctl, on any filesystem.
func TestCreateSnapshotInheritFDValidation(t *testing.T) {
	dir := t.TempDir()
	fd := openDirFd(t, dir)
	g := QgroupID(1, 9)
	if err := CreateSnapshotInheritFD(fd, fd, "a/b", true, g); !errors.Is(err, ErrInvalidSnapshotName) {
		t.Errorf("bad name: %v", err)
	}
	for _, q := range []uint64{QgroupID(0, 300), QgroupID(2, 9), QgroupID(1, 0)} {
		if err := CreateSnapshotInheritFD(fd, fd, "s", true, q); !errors.Is(err, ErrInvalidQgroupID) {
			t.Errorf("group %s: %v", FormatQgroupID(q), err)
		}
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ffd, err := unix.Open(f, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(ffd)
	if err := CreateSnapshotInheritFD(ffd, fd, "s", true, g); err == nil || !strings.Contains(err.Error(), "directories") {
		t.Errorf("file source: %v", err)
	}
	if err := CreateSnapshotInheritFD(fd, ffd, "s", true, g); err == nil || !strings.Contains(err.Error(), "directories") {
		t.Errorf("file dest: %v", err)
	}
	// A plain directory is not a subvolume root (nor, off btrfs, on btrfs).
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CreateSnapshotInheritFD(openDirFd(t, sub), fd, "s", true, g); err == nil {
		t.Error("non-subvolume source accepted")
	}
	if err := CreateSnapshotInheritFD(-1, fd, "s", true, g); err == nil {
		t.Error("bad source fd accepted")
	}
}

// Real btrfs: a snapshot made with CreateSnapshotInheritFD (and its writable
// copy) joins the group and leaves the qgroup numbers consistent. Needs
// btrfs and CAP_SYS_ADMIN, like the other quota tests.
func TestCreateSnapshotInheritFDKeepsQgroupsConsistent(t *testing.T) {
	requireQuotaCap(t)
	dir := testDir(t)
	src := filepath.Join(dir, "@drive")
	if err := CreateSubvolume(src); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteSubvolume(src) })
	if err := os.WriteFile(filepath.Join(src, "data"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnableQuota(src); err != nil {
		t.Fatal(err)
	}
	if err := RescanQuotaWait(src); err != nil {
		t.Fatal(err)
	}
	g := QgroupID(1, 0xfeed)
	if err := CreateQgroup(src, g); err != nil {
		t.Fatal(err)
	}
	id, err := SubvolumeID(src)
	if err != nil {
		t.Fatal(err)
	}
	if rescan, err := AssignQgroup(src, QgroupID(0, id), g); err != nil {
		t.Fatal(err)
	} else if rescan {
		if err := RescanQuotaWait(src); err != nil {
			t.Fatal(err)
		}
	}
	srcFd := openDirFd(t, src)
	parents, err := QgroupParents(srcFd, QgroupID(0, id))
	if err != nil {
		t.Fatal(err)
	}
	if m, _, err := ClassifyMembership(parents, g); err != nil || m != MemberExpected {
		t.Fatalf("source membership: %v %v", m, err)
	}
	dirFd := openDirFd(t, dir)
	for _, tc := range []struct {
		name string
		ro   bool
	}{{"@snap-ro", true}, {"@copy-rw", false}} {
		if err := CreateSnapshotInheritFD(srcFd, dirFd, tc.name, tc.ro, g); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		p := filepath.Join(dir, tc.name)
		t.Cleanup(func() { DeleteSubvolume(p) })
		bad, err := QuotaInconsistent(p)
		if err != nil || bad {
			t.Fatalf("%s: qgroups inconsistent=%v err=%v", tc.name, bad, err)
		}
		sid, err := SubvolumeID(p)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := QgroupParents(dirFd, QgroupID(0, sid))
		if err != nil {
			t.Fatal(err)
		}
		if m, _, err := ClassifyMembership(sp, g); err != nil || m != MemberExpected {
			t.Fatalf("%s membership: %v %v", tc.name, m, err)
		}
		ro, err := GetReadOnly(p)
		if err == nil && ro != tc.ro {
			t.Fatalf("%s: read-only = %v", tc.name, ro)
		}
	}
}
