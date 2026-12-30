// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// QgroupMembers returns the qgroups that are direct members of qgroup g (its
// children: lower-level qgroups), in the filesystem holding the directory
// open at fd. Requires CAP_SYS_ADMIN.
func QgroupMembers(fd int, g uint64) ([]uint64, error) {
	related, err := QgroupParents(fd, g) // relation items keyed by g: children and parents
	if err != nil {
		return nil, err
	}
	var members []uint64
	for _, q := range related {
		if q>>qgroupLevelShift < g>>qgroupLevelShift {
			members = append(members, q)
		}
	}
	return members, nil
}

// RemoveQgroupRelation takes qgroup src out of qgroup dst and reports
// whether the kernel asks for a rescan. No such relation is no error.
// Requires CAP_SYS_ADMIN.
func RemoveQgroupRelation(fsPath string, src, dst uint64) (needRescan bool, err error) {
	args := ioctlQgroupAssignArgs{Assign: 0, Src: src, Dst: dst}
	r, err := ioctlPath(fsPath, iocQgroupAssign, unsafe.Pointer(&args))
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("btrfs: remove qgroup %s from %s: %w", FormatQgroupID(src), FormatQgroupID(dst), err)
	}
	return r > 0, nil
}

// DestroyQgroup destroys qgroup q. A missing qgroup is no error. Requires
// CAP_SYS_ADMIN.
func DestroyQgroup(fsPath string, q uint64) error {
	args := ioctlQgroupCreateArgs{Create: 0, Qgroupid: q}
	if _, err := ioctlPath(fsPath, iocQgroupCreate, unsafe.Pointer(&args)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("btrfs: destroy qgroup %s: %w", FormatQgroupID(q), err)
	}
	return nil
}
