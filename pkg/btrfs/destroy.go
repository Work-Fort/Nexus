// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SnapDestroyAt destroys the subvolume name in the directory open as parentFd
// (BTRFS_IOC_SNAP_DESTROY). parentFd must not be an O_PATH descriptor. The
// kernel refuses a subvolume that holds nested subvolumes (ENOTEMPTY), so
// nothing is removed then.
func SnapDestroyAt(parentFd int, name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
		return fmt.Errorf("invalid subvolume name %q: %w", name, unix.EINVAL)
	}
	var args ioctlVolArgs
	if len(name) > len(args.Name)-1 {
		return ErrNameTooLong
	}
	copy(args.Name[:], name)
	return ioctl(uintptr(parentFd), iocSnapDestroy, uintptr(unsafe.Pointer(&args)))
}

// SubvolumeAtFd reports whether the open directory fd (O_PATH is enough),
// described by st, is the root of a btrfs subvolume.
func SubvolumeAtFd(fd int, st *unix.Stat_t) (bool, error) { return subvolumeAtFd(fd, st) }

// ReadOnlyAt reports whether the subvolume open as fd (not O_PATH) is
// read-only.
func ReadOnlyAt(fd int) (bool, error) {
	var flags uint64
	if err := ioctl(uintptr(fd), iocSubvolGetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return false, fmt.Errorf("btrfs: get flags: %w", err)
	}
	return flags&subvolRdonly != 0, nil
}

// SetReadOnlyAt sets or clears the read-only flag of the subvolume open as fd
// (not O_PATH).
func SetReadOnlyAt(fd int, readOnly bool) error {
	var flags uint64
	if err := ioctl(uintptr(fd), iocSubvolGetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return fmt.Errorf("btrfs: get flags: %w", err)
	}
	if readOnly {
		flags |= subvolRdonly
	} else {
		flags &^= subvolRdonly
	}
	if err := ioctl(uintptr(fd), iocSubvolSetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return fmt.Errorf("btrfs: set flags: %w", err)
	}
	return nil
}

// DestroySubvolume asks the kernel to destroy the subvolume at path, as the
// caller, and never falls back to removing files one by one: it either
// removes the whole subvolume or leaves it untouched. A read-only subvolume
// has its flag cleared for the attempt and set again if it fails.
//
// Without privilege the kernel allows it only on filesystems mounted with
// user_subvol_rm_allowed (EPERM otherwise) and with write and search
// permission on the subvolume root (EACCES otherwise); callers with a
// privileged helper hand those failures to it. A path that is not a
// subvolume fails with ErrNotSubvolume; a missing one with fs.ErrNotExist.
func DestroySubvolume(path string) error {
	return destroySubvolume(path, deleteOps{
		isSubvolume: IsSubvolume,
		snapDestroy: snapDestroy,
		getReadOnly: GetReadOnly,
		setReadOnly: SetReadOnly,
	})
}

func destroySubvolume(path string, ops deleteOps) error {
	path = filepath.Clean(path)
	if _, err := os.Lstat(path); err != nil {
		return fmt.Errorf("btrfs: destroy %s: %w", path, err)
	}
	subvol, err := ops.isSubvolume(path)
	if err != nil {
		return fmt.Errorf("btrfs: destroy %s: %w", path, err)
	}
	if !subvol {
		return fmt.Errorf("btrfs: destroy %s: %w", path, ErrNotSubvolume)
	}
	parent, name := filepath.Dir(path), filepath.Base(path)
	destroyErr := ops.snapDestroy(parent, name)
	if errors.Is(destroyErr, unix.EROFS) {
		if ro, err := ops.getReadOnly(path); err == nil && ro {
			if err := ops.setReadOnly(path, false); err != nil {
				return fmt.Errorf("btrfs: destroy %s: snap destroy: %w; cannot clear read-only: %w", path, destroyErr, err)
			}
			if destroyErr = ops.snapDestroy(parent, name); destroyErr != nil {
				ops.setReadOnly(path, true) //nolint:errcheck // best-effort; the destroy error matters more
			}
		}
	}
	if destroyErr != nil {
		return fmt.Errorf("btrfs: destroy %s: snap destroy: %w", path, destroyErr)
	}
	return nil
}
