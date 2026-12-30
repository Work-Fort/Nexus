// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrMountPoint is returned by SubvolumeIDAt for a directory entry that
// something is mounted on: the parent directory then says nothing about what
// is visible there.
var ErrMountPoint = errors.New("btrfs: is a mount point")

const (
	rootTreeObjectID = 1   // BTRFS_ROOT_TREE_OBJECTID
	rootRefKeyType   = 156 // BTRFS_ROOT_REF_KEY
	rootRefSize      = 18  // struct btrfs_root_ref, before its name
)

// SubvolumeIDAt returns the ID of the subvolume that is the entry name of the
// directory open at parentFd (not O_PATH). The subvolume itself is never
// opened, so its owner and mode don't matter: the ID is read from the
// filesystem's root tree, which records the parent directory and name of
// every subvolume. A symlink or anything else that is not a subvolume root is
// ErrNotSubvolume, and a mount point is ErrMountPoint. Requires
// CAP_SYS_ADMIN, and no permission on the subvolume.
func SubvolumeIDAt(parentFd int, name string) (uint64, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return 0, fmt.Errorf("btrfs: invalid subvolume name %q: %w", name, unix.EINVAL)
	}
	// fstatat(AT_SYMLINK_NOFOLLOW), which also tells a mount point.
	var stx unix.Statx_t
	if err := unix.Statx(parentFd, name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT,
		unix.STATX_TYPE|unix.STATX_INO, &stx); err != nil {
		return 0, fmt.Errorf("btrfs: stat %s: %w", name, err)
	}
	if err := checkSubvolumeEntry(&stx); err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	// Not a mount point, so the entry is on its parent's filesystem.
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(parentFd, &sfs); err != nil {
		return 0, fmt.Errorf("btrfs: fstatfs: %w", err)
	}
	if sfs.Type != superMagic {
		return 0, fmt.Errorf("%s: %w", name, ErrNotBtrfs)
	}
	var dir unix.Stat_t
	if err := unix.Fstat(parentFd, &dir); err != nil {
		return 0, fmt.Errorf("btrfs: fstat parent of %s: %w", name, err)
	}
	lookup := ioctlInoLookupArgs{Objectid: firstFreeObjID}
	if err := ioctl(uintptr(parentFd), iocInoLookup, uintptr(unsafe.Pointer(&lookup))); err != nil {
		return 0, fmt.Errorf("btrfs: ino lookup of the parent of %s: %w", name, err)
	}
	return findRootRef(lookup.Treeid, dir.Ino, name, func(args *ioctlSearchArgs) error {
		return ioctl(uintptr(parentFd), iocTreeSearch, uintptr(unsafe.Pointer(args)))
	})
}

// checkSubvolumeEntry checks that a directory entry, described by stx without
// following symlinks, is a directory with a subvolume root's inode number and
// not a mount point.
func checkSubvolumeEntry(stx *unix.Statx_t) error {
	switch {
	case stx.Mode&unix.S_IFMT != unix.S_IFDIR:
		return ErrNotSubvolume
	case stx.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0:
		return fmt.Errorf("btrfs: kernel can't tell mount points (needs Linux 5.8): %w", unix.EOPNOTSUPP)
	case stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0:
		return ErrMountPoint
	case stx.Ino != firstFreeObjID:
		return ErrNotSubvolume
	}
	return nil
}

// findRootRef looks for the subvolume called name in the directory inode
// dirIno of the subvolume parentID, among parentID's ROOT_REF items. search
// runs one BTRFS_IOC_TREE_SEARCH.
func findRootRef(parentID, dirIno uint64, name string, search func(*ioctlSearchArgs) error) (uint64, error) {
	minOffset := uint64(0)
	for {
		var args ioctlSearchArgs
		args.Key = ioctlSearchKey{
			TreeID: rootTreeObjectID, MinObjectid: parentID, MaxObjectid: parentID,
			MinOffset: minOffset, MaxOffset: ^uint64(0),
			MaxTransid: ^uint64(0),
			MinType:    rootRefKeyType, MaxType: rootRefKeyType,
			NrItems: 4096,
		}
		if err := search(&args); err != nil {
			return 0, fmt.Errorf("btrfs: search root tree for %s: %w", name, err)
		}
		var id, last uint64
		err := forEachTreeItem(args.Buf[:], int(args.Key.NrItems), func(it treeItem) error {
			last = it.offset
			if it.typ != rootRefKeyType || it.objectid != parentID {
				return nil
			}
			refDir, refName, err := parseRootRef(it.data)
			if err != nil {
				return err
			}
			if refDir == dirIno && refName == name {
				id = it.offset
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
		if id != 0 {
			return id, CheckSubvolumeID(id)
		}
		if args.Key.NrItems == 0 || last == ^uint64(0) {
			return 0, fmt.Errorf("btrfs: no subvolume %s in its parent directory: %w", name, unix.ENOENT)
		}
		minOffset = last + 1
	}
}

// parseRootRef decodes a struct btrfs_root_ref and the name after it.
func parseRootRef(data []byte) (dirIno uint64, name string, err error) {
	if len(data) < rootRefSize {
		return 0, "", errors.New("btrfs: truncated root ref")
	}
	n := int(binary.LittleEndian.Uint16(data[16:]))
	if len(data) < rootRefSize+n {
		return 0, "", errors.New("btrfs: truncated root ref name")
	}
	return binary.LittleEndian.Uint64(data), string(data[rootRefSize : rootRefSize+n]), nil
}
