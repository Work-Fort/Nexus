// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrInvalidSnapshotName is returned for a snapshot name that is not a
// single clean path component.
var ErrInvalidSnapshotName = errors.New("btrfs: invalid snapshot name")

// ErrQgroupMembership is returned when a subvolume's level-1 qgroup
// membership is not the one expected.
var ErrQgroupMembership = errors.New("btrfs: unexpected qgroup membership")

// ValidateSnapshotName checks that name is a single clean basename: not
// empty, not "." or "..", without "/" or NUL, and not longer than a
// subvolume name may be.
func ValidateSnapshotName(name string) error {
	switch {
	case name == "", name == ".", name == "..":
		return fmt.Errorf("%w: %q", ErrInvalidSnapshotName, name)
	case strings.ContainsAny(name, "/\x00"):
		return fmt.Errorf("%w: %q: contains / or NUL", ErrInvalidSnapshotName, name)
	case len(name) > subvolNameMax:
		return fmt.Errorf("%w: %q: %w", ErrInvalidSnapshotName, name, ErrNameTooLong)
	}
	return nil
}

// fdFSID returns the btrfs filesystem UUID of the filesystem holding fd,
// failing when fd is not on btrfs.
func fdFSID(fd int) ([16]byte, error) {
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return [16]byte{}, fmt.Errorf("btrfs: fstatfs: %w", err)
	}
	if sfs.Type != superMagic {
		return [16]byte{}, ErrNotBtrfs
	}
	var args ioctlFsInfoArgs
	if err := ioctl(uintptr(fd), iocFsInfo, uintptr(unsafe.Pointer(&args))); err != nil {
		return [16]byte{}, fmt.Errorf("btrfs: fs info: %w", err)
	}
	return args.FSID, nil
}

// CreateSnapshotInheritFD snapshots the subvolume open at srcFd into the
// directory open at dstParentFd as name, joining the level-1 qgroup group as
// it is created (no rescan). It never reopens paths: both descriptors are
// checked (directories, the source a subvolume root, both on the same btrfs
// filesystem) and the snapshot ioctl is issued on them directly. The
// descriptors must not be O_PATH. Requires CAP_SYS_ADMIN.
func CreateSnapshotInheritFD(srcFd, dstParentFd int, name string, readOnly bool, group uint64) error {
	if err := ValidateSnapshotName(name); err != nil {
		return err
	}
	if _, err := ParseGroupQgroupID(FormatQgroupID(group)); err != nil || group>>qgroupLevelShift != 1 {
		return fmt.Errorf("%w: %s: want a level-1 qgroup", ErrInvalidQgroupID, FormatQgroupID(group))
	}
	var src, dst unix.Stat_t
	if err := unix.Fstat(srcFd, &src); err != nil {
		return fmt.Errorf("btrfs: fstat source: %w", err)
	}
	if err := unix.Fstat(dstParentFd, &dst); err != nil {
		return fmt.Errorf("btrfs: fstat dest parent: %w", err)
	}
	if src.Mode&unix.S_IFMT != unix.S_IFDIR || dst.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("btrfs: snapshot: source and dest parent must be directories")
	}
	if src.Ino != firstFreeObjID {
		return fmt.Errorf("btrfs: snapshot source: %w", ErrNotSubvolume)
	}
	srcFS, err := fdFSID(srcFd)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot source: %w", err)
	}
	dstFS, err := fdFSID(dstParentFd)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot dest parent: %w", err)
	}
	if srcFS != dstFS {
		return fmt.Errorf("btrfs: snapshot: source and dest parent are on different filesystems")
	}

	buf := make([]uint64, qgroupInheritWords+1)
	buf[1] = 1 // num_qgroups
	buf[qgroupInheritWords] = group

	var args ioctlVolArgsV2
	args.Fd = int64(srcFd)
	args.Flags = subvolQgroupInherit
	if readOnly {
		args.Flags |= subvolRdonly
	}
	args.Unused[0] = uint64(len(buf) * 8)
	args.Unused[1] = uint64(uintptr(unsafe.Pointer(&buf[0])))
	copy(args.Name[:], name)
	err = ioctl(uintptr(dstParentFd), iocSnapCreateV2, uintptr(unsafe.Pointer(&args)))
	runtime.KeepAlive(buf)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot %s (qgroup inherit %s): %w", name, FormatQgroupID(group), err)
	}
	return nil
}

// Tree search (BTRFS_IOC_TREE_SEARCH) over the quota tree.
const (
	iocTreeSearch         = 0xD0009411 // _IOWR(0x94, 17, btrfs_ioctl_search_args)
	quotaTreeObjectID     = 8          // BTRFS_QUOTA_TREE_OBJECTID
	qgroupRelationKeyType = 246        // BTRFS_QGROUP_RELATION_KEY
	searchHeaderSize      = 32         // struct btrfs_ioctl_search_header
)

// ioctlSearchKey maps to struct btrfs_ioctl_search_key (104 bytes).
type ioctlSearchKey struct {
	TreeID      uint64
	MinObjectid uint64
	MaxObjectid uint64
	MinOffset   uint64
	MaxOffset   uint64
	MinTransid  uint64
	MaxTransid  uint64
	MinType     uint32
	MaxType     uint32
	NrItems     uint32
	Unused      uint32
	Unused1     [4]uint64
}

// ioctlSearchArgs maps to struct btrfs_ioctl_search_args (4096 bytes).
type ioctlSearchArgs struct {
	Key ioctlSearchKey
	Buf [4096 - 104]byte
}

// QgroupParents returns the qgroups that qgroup q is a direct member of, in
// the filesystem holding the directory open at fd, read from the quota tree.
// Requires CAP_SYS_ADMIN. Quotas being off is ErrQuotaNotEnabled.
func QgroupParents(fd int, q uint64) ([]uint64, error) {
	var parents []uint64
	minOffset := uint64(0)
	for {
		var args ioctlSearchArgs
		args.Key = ioctlSearchKey{
			TreeID: quotaTreeObjectID, MinObjectid: q, MaxObjectid: q,
			MinOffset: minOffset, MaxOffset: ^uint64(0),
			MaxTransid: ^uint64(0),
			MinType:    qgroupRelationKeyType, MaxType: qgroupRelationKeyType,
			NrItems: 4096,
		}
		if err := ioctl(uintptr(fd), iocTreeSearch, uintptr(unsafe.Pointer(&args))); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil, ErrQuotaNotEnabled
			}
			return nil, fmt.Errorf("btrfs: search quota tree for %s: %w", FormatQgroupID(q), err)
		}
		got, last, err := parseRelationItems(args.Buf[:], int(args.Key.NrItems), q)
		if err != nil {
			return nil, err
		}
		parents = append(parents, got...)
		if args.Key.NrItems == 0 || last == ^uint64(0) {
			return parents, nil
		}
		minOffset = last + 1
	}
}

// treeItem is one result of BTRFS_IOC_TREE_SEARCH.
type treeItem struct {
	objectid, offset uint64
	typ              uint32
	data             []byte
}

// forEachTreeItem calls fn for each of the n search results in buf.
func forEachTreeItem(buf []byte, n int, fn func(treeItem) error) error {
	off := 0
	for i := 0; i < n; i++ {
		if off+searchHeaderSize > len(buf) {
			return fmt.Errorf("btrfs: truncated tree search result")
		}
		h := buf[off : off+searchHeaderSize]
		start := off + searchHeaderSize
		off = start + int(binary.LittleEndian.Uint32(h[28:]))
		if off > len(buf) {
			return fmt.Errorf("btrfs: truncated tree search item")
		}
		if err := fn(treeItem{
			objectid: binary.LittleEndian.Uint64(h[8:]),
			offset:   binary.LittleEndian.Uint64(h[16:]),
			typ:      binary.LittleEndian.Uint32(h[24:]),
			data:     buf[start:off],
		}); err != nil {
			return err
		}
	}
	return nil
}

// parseRelationItems decodes n search results from buf, returning the
// offsets (parents) of the relation items of child and the last offset seen.
func parseRelationItems(buf []byte, n int, child uint64) (parents []uint64, last uint64, err error) {
	err = forEachTreeItem(buf, n, func(it treeItem) error {
		last = it.offset
		if it.typ == qgroupRelationKeyType && it.objectid == child {
			parents = append(parents, it.offset)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return parents, last, nil
}

// Membership is a subvolume's level-1 qgroup membership.
type Membership int

const (
	// MemberNone: the qgroup is in no level-1 qgroup.
	MemberNone Membership = iota
	// MemberExpected: the qgroup is in exactly the expected level-1 qgroup.
	MemberExpected
)

// ClassifyMembership checks the parents of a level-0 qgroup against the
// level-1 group expected. expected 0 accepts any single level-1 group. Being
// in an unexpected level-1 group, or in more than one, is
// ErrQgroupMembership. It returns the level-1 group the qgroup is in.
func ClassifyMembership(parents []uint64, expected uint64) (Membership, uint64, error) {
	var level1 []uint64
	for _, p := range parents {
		if p>>qgroupLevelShift == 1 {
			level1 = append(level1, p)
		}
	}
	switch {
	case len(level1) == 0:
		return MemberNone, 0, nil
	case len(level1) > 1:
		return 0, 0, fmt.Errorf("%w: in %d level-1 qgroups", ErrQgroupMembership, len(level1))
	case expected != 0 && level1[0] != expected:
		return 0, 0, fmt.Errorf("%w: in %s, want %s", ErrQgroupMembership, FormatQgroupID(level1[0]), FormatQgroupID(expected))
	}
	return MemberExpected, level1[0], nil
}
