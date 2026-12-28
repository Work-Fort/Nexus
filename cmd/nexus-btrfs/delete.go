// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// deleteOps are the btrfs operations of deleteSubvolume, replaceable in tests.
type deleteOps struct {
	// isSubvolume reports whether the open directory fd (O_PATH), described
	// by st, is a btrfs subvolume root.
	isSubvolume func(fd int, st *unix.Stat_t) (bool, error)
	// mountID returns the mount ID of the open fd.
	mountID func(fd int) (uint64, error)
	// readOnly and setReadOnly read and change the read-only flag of the
	// subvolume open (not O_PATH) as fd.
	readOnly    func(fd int) (bool, error)
	setReadOnly func(fd int, ro bool) error
	// destroy destroys the subvolume name in the directory open as parentFd.
	destroy func(parentFd int, name string) error
}

var btrfsDeleteOps = deleteOps{
	isSubvolume: btrfs.SubvolumeAtFd,
	mountID:     mountID,
	readOnly:    btrfs.ReadOnlyAt,
	setReadOnly: btrfs.SetReadOnlyAt,
	destroy:     btrfs.SnapDestroyAt,
}

func mountID(fd int) (uint64, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stx); err != nil {
		return 0, fmt.Errorf("statx: %w", err)
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("statx: no mount ID")
	}
	return stx.Mnt_id, nil
}

// beneath resolves a name in a directory fd: never through a symlink, a
// magic link, "..", or into another mount.
const beneath = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

// runDelete handles "nexus-btrfs delete <subvolume-path>".
func runDelete(roots *helperroots.Roots, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: nexus-btrfs delete <subvolume-path>")
	}
	return deleteSubvolume(roots, args[0], btrfsDeleteOps)
}

// deleteSubvolume destroys the btrfs subvolume at path with
// BTRFS_IOC_SNAP_DESTROY, using the helper's CAP_SYS_ADMIN, so files the
// daemon does not own (a guest's database directory, say) go with it. The
// kernel removes the subvolume as a whole or not at all; a subvolume holding
// nested subvolumes is refused (ENOTEMPTY) and left as it was.
//
// path must be beneath one of the storage roots, not a root itself. Its
// parent is opened without following symlinks and the subvolume is named
// relative to that descriptor, so the destroy acts on the directory that was
// checked. The target must be the root of a btrfs subvolume and not a mount
// point. A read-only subvolume has its flag cleared for the destroy (and set
// again if the destroy fails) when the helper may open it for reading; the
// privileged destroy does not need it cleared.
func deleteSubvolume(roots *helperroots.Roots, path string, ops deleteOps) error {
	for _, r := range roots.List() {
		if path == r.Path || path == r.Real {
			return fmt.Errorf("%s: refusing to delete a storage root", path)
		}
	}
	parentPath, name, err := roots.OpenParent(path)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parentPath) }()
	// The ioctl needs a real descriptor, not O_PATH; reopen the same
	// directory through the one already checked.
	parentFd, err := unix.Openat(parentPath, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open parent of %s: %w", path, err)
	}
	defer func() { _ = unix.Close(parentFd) }()

	// O_PATH needs no permission on the subvolume root itself, which may
	// belong to another user (mode 0700).
	target, err := unix.Openat2(parentFd, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: beneath,
	})
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = unix.Close(target) }()
	var st unix.Stat_t
	if err := unix.Fstat(target, &st); err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if ok, err := ops.isSubvolume(target, &st); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	} else if !ok {
		return fmt.Errorf("%s: %w", path, btrfs.ErrNotSubvolume)
	}
	parentMnt, err := ops.mountID(parentFd)
	if err != nil {
		return fmt.Errorf("parent of %s: %w", path, err)
	}
	targetMnt, err := ops.mountID(target)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if parentMnt != targetMnt {
		return fmt.Errorf("%s: refusing to delete a mount point", path)
	}

	roFd := clearReadOnly(parentFd, name, &st, ops)
	if roFd >= 0 {
		defer func() { _ = unix.Close(roFd) }()
	}
	if err := ops.destroy(parentFd, name); err != nil {
		if roFd >= 0 {
			_ = ops.setReadOnly(roFd, true) // best-effort; the destroy error matters more
		}
		return fmt.Errorf("destroy subvolume %s: %w", path, err)
	}
	return nil
}

// clearReadOnly clears the read-only flag of the subvolume name in parentFd,
// if it is set and the subvolume can be opened for reading as the one
// described by st. It returns the descriptor it opened, for setting the flag
// again, or -1 when nothing was changed.
func clearReadOnly(parentFd int, name string, st *unix.Stat_t, ops deleteOps) int {
	fd, err := unix.Openat2(parentFd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: beneath,
	})
	if err != nil {
		return -1
	}
	var now unix.Stat_t
	changed := false
	if unix.Fstat(fd, &now) == nil && now.Dev == st.Dev && now.Ino == st.Ino {
		if ro, err := ops.readOnly(fd); err == nil && ro {
			changed = ops.setReadOnly(fd, false) == nil
		}
	}
	if !changed {
		_ = unix.Close(fd)
		return -1
	}
	return fd
}
