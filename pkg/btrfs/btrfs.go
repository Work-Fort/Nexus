// SPDX-License-Identifier: Apache-2.0

// Package btrfs provides pure-Go wrappers for Linux btrfs kernel ioctls.
// Subvolume and snapshot management works without CGo or CAP_SYS_ADMIN.
// Quota write operations (EnableQuota, SetQuota) require CAP_SYS_ADMIN.
// GetQuotaUsage reads from sysfs and works without capabilities.
package btrfs

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

var (
	// ErrNotBtrfs is returned when an operation is attempted on a non-btrfs filesystem.
	ErrNotBtrfs = errors.New("btrfs: not a btrfs filesystem")

	// ErrNotSubvolume is returned when a path is not a btrfs subvolume.
	ErrNotSubvolume = errors.New("btrfs: not a subvolume")

	// ErrExists is returned when the destination already exists.
	ErrExists = errors.New("btrfs: already exists")

	// ErrNameTooLong is returned when a subvolume or snapshot name exceeds the kernel limit.
	ErrNameTooLong = errors.New("btrfs: name too long")

	// ErrInvalidSubvolumeID is returned for an ID that is not a subvolume's.
	ErrInvalidSubvolumeID = errors.New("btrfs: invalid subvolume id")

	// ErrQuotaNotEnabled is returned when quotas are not enabled on the filesystem.
	ErrQuotaNotEnabled = errors.New("btrfs: quotas not enabled")
)

// subvolNameMax is the maximum length of a subvolume name (BTRFS_SUBVOL_NAME_MAX).
const subvolNameMax = len(ioctlVolArgsV2{}.Name) - 1

// QuotaUsage contains disk usage and quota limits for a btrfs subvolume.
type QuotaUsage struct {
	Referenced    uint64 // total bytes referenced by this subvolume
	Exclusive     uint64 // bytes exclusive to this subvolume (not shared via CoW)
	MaxReferenced uint64 // quota limit (0 = unlimited)
	MaxExclusive  uint64 // exclusive limit (0 = unlimited)
}

// IsBtrfs reports whether the given path resides on a btrfs filesystem.
func IsBtrfs(path string) (bool, error) {
	var sfs unix.Statfs_t
	if err := unix.Statfs(path, &sfs); err != nil {
		return false, fmt.Errorf("btrfs: statfs %s: %w", path, err)
	}
	return sfs.Type == superMagic, nil
}

// GetFSID returns the filesystem UUID for the btrfs filesystem containing path.
// Does not require CAP_SYS_ADMIN.
func GetFSID(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return "", fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var args ioctlFsInfoArgs
	if err := ioctl(uintptr(fd), iocFsInfo, uintptr(unsafe.Pointer(&args))); err != nil {
		return "", fmt.Errorf("btrfs: fs info %s: %w", path, err)
	}

	return formatFSID(args.FSID), nil
}

// formatFSID formats a 16-byte btrfs FSID as a standard UUID string.
func formatFSID(fsid [16]byte) string {
	h := hex.EncodeToString(fsid[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// IsSubvolume reports whether the given path is a btrfs subvolume root.
// A btrfs subvolume root has inode number 256 (BTRFS_FIRST_FREE_OBJECTID)
// on a btrfs filesystem.
func IsSubvolume(path string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return false, fmt.Errorf("btrfs: lstat %s: %w", path, err)
	}
	if st.Ino != firstFreeObjID {
		return false, nil
	}
	return IsBtrfs(path)
}

// CreateSubvolume creates a new btrfs subvolume at path.
// The parent directory must exist and reside on a btrfs filesystem.
func CreateSubvolume(path string) error {
	parent := filepath.Dir(path)
	name := filepath.Base(path)

	if len(name) > subvolNameMax {
		return fmt.Errorf("btrfs: create subvolume %s: %w", path, ErrNameTooLong)
	}

	ok, err := IsBtrfs(parent)
	if err != nil {
		return fmt.Errorf("btrfs: create subvolume: %w", err)
	}
	if !ok {
		return fmt.Errorf("btrfs: create subvolume %s: %w", path, ErrNotBtrfs)
	}

	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("btrfs: create subvolume %s: %w", path, ErrExists)
	}

	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open parent %s: %w", parent, err)
	}
	defer unix.Close(fd)

	var args ioctlVolArgsV2
	copy(args.Name[:], name)

	if err := ioctl(uintptr(fd), iocSubvolCreateV2, uintptr(unsafe.Pointer(&args))); err != nil {
		return fmt.Errorf("btrfs: create subvolume %s: %w", path, err)
	}
	return nil
}

// GetReadOnly reports whether the subvolume at path has the read-only flag set.
func GetReadOnly(path string) (bool, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return false, fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var flags uint64
	if err := ioctl(uintptr(fd), iocSubvolGetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return false, fmt.Errorf("btrfs: get flags %s: %w", path, err)
	}
	return flags&subvolRdonly != 0, nil
}

// SetReadOnly sets or clears the read-only flag on the subvolume at path.
func SetReadOnly(path string, readOnly bool) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var flags uint64
	if err := ioctl(uintptr(fd), iocSubvolGetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return fmt.Errorf("btrfs: get flags %s: %w", path, err)
	}

	if readOnly {
		flags |= subvolRdonly
	} else {
		flags &^= subvolRdonly
	}

	if err := ioctl(uintptr(fd), iocSubvolSetflags, uintptr(unsafe.Pointer(&flags))); err != nil {
		return fmt.Errorf("btrfs: set flags %s: %w", path, err)
	}
	return nil
}

// DeleteSubvolume removes the btrfs subvolume (or snapshot) at path.
//
// It asks the kernel to destroy the subvolume, which is atomic and also removes
// files owned by other users. Unprivileged callers may do so on filesystems
// mounted with user_subvol_rm_allowed, given write and search permission on the
// subvolume root and its parent.
//
// If the kernel does not allow or support that (EPERM, ENOTTY, EOPNOTSUPP), the
// contents are removed file by file and the empty subvolume with rmdir
// (unprivileged since kernel 4.18). That can fail part way through on files the
// caller may not remove. Any other failure, such as a busy or nested subvolume
// or a subvolume root the caller may not write (EACCES), leaves the contents
// untouched.
//
// When removing file by file, a nested subvolume of the same filesystem is
// destroyed by the kernel if allowed, or else emptied the same way and removed
// with rmdir. A mount point inside the tree is never entered or unmounted: it
// fails the removal with EXDEV.
func DeleteSubvolume(path string) error {
	return deleteSubvolume(path, deleteOps{
		isSubvolume:   IsSubvolume,
		snapDestroy:   snapDestroy,
		getReadOnly:   GetReadOnly,
		setReadOnly:   SetReadOnly,
		isMountPoint:  isMountPoint,
		device:        func(_ string, st *unix.Stat_t) uint64 { return st.Dev },
		subvolumeAtFd: subvolumeAtFd,
	})
}

// deleteOps are the kernel operations of deleteSubvolume, replaceable in tests.
type deleteOps struct {
	isSubvolume func(path string) (bool, error)
	snapDestroy func(parent, name string) error
	getReadOnly func(path string) (bool, error)
	setReadOnly func(path string, readOnly bool) error
	// isMountPoint reports whether path is a mount point.
	isMountPoint func(path string) (bool, error)
	// device returns the device of the directory at path, described by st.
	device func(path string, st *unix.Stat_t) uint64
	// subvolumeAtFd reports whether the open directory fd, described by st,
	// is the root of a btrfs subvolume.
	subvolumeAtFd func(fd int, st *unix.Stat_t) (bool, error)
}

// subvolumeAtFd reports whether the open directory fd (O_PATH is enough),
// described by st, is a btrfs subvolume root: it has the first free object ID
// as inode number on a btrfs filesystem. It works on the descriptor itself; a
// path-based check of /proc/self/fd/N would look at the link, not the
// directory.
func subvolumeAtFd(fd int, st *unix.Stat_t) (bool, error) {
	if st.Ino != firstFreeObjID {
		return false, nil
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return false, fmt.Errorf("btrfs: fstatfs: %w", err)
	}
	return sfs.Type == superMagic, nil
}

// isMountPoint reports whether path, a directory that is not a symlink, is a
// mount point according to /proc/self/mountinfo. The device number can't tell:
// every btrfs subvolume has its own.
func isMountPoint(path string) (bool, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false, err
	}
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter(real))
	if err != nil {
		return false, err
	}
	return len(mounts) > 0, nil
}

// fdPath names the open file descriptor fd as a path, so path-based
// operations act on the file it refers to whatever happens to its name.
func fdPath(fd int) string {
	return fmt.Sprintf("/proc/self/fd/%d", fd)
}

func deleteSubvolume(path string, ops deleteOps) error {
	path = filepath.Clean(path)
	if _, err := os.Lstat(path); err != nil {
		return fmt.Errorf("btrfs: delete %s: %w", path, err)
	}

	subvol, err := ops.isSubvolume(path)
	if err != nil {
		return fmt.Errorf("btrfs: delete %s: %w", path, err)
	}
	if !subvol {
		if err := removeTree(path, ops); err != nil {
			return fmt.Errorf("btrfs: delete %s: %w", path, err)
		}
		return nil
	}

	parent, name := filepath.Dir(path), filepath.Base(path)
	destroyErr := ops.snapDestroy(parent, name)

	// An unprivileged caller can't destroy a read-only subvolume: the kernel
	// wants write permission on its root. Clear the flag and ask again.
	clearedReadOnly := false
	// Otherwise EROFS is about the mount, and there is no flag to clear.
	if errors.Is(destroyErr, unix.EROFS) {
		if ro, err := ops.getReadOnly(path); err == nil && ro {
			if err := ops.setReadOnly(path, false); err != nil {
				return fmt.Errorf("btrfs: delete %s: snap destroy: %w; cannot clear read-only: %w", path, destroyErr, err)
			}
			clearedReadOnly = true
			destroyErr = ops.snapDestroy(parent, name)
		}
	}

	switch {
	case destroyErr == nil:
		return nil
	// Not EACCES: the subvolume root itself is not writable, so removing file
	// by file could empty part of it and then fail.
	case errors.Is(destroyErr, unix.EPERM), errors.Is(destroyErr, unix.ENOTTY),
		errors.Is(destroyErr, unix.EOPNOTSUPP):
		if err := removeTree(path, ops); err != nil {
			return fmt.Errorf("btrfs: delete %s: snap destroy: %w; remove: %w", path, destroyErr, err)
		}
		return nil
	default:
		if clearedReadOnly {
			ops.setReadOnly(path, true) //nolint:errcheck // best-effort; the destroy error matters more
		}
		return fmt.Errorf("btrfs: delete %s: snap destroy: %w", path, destroyErr)
	}
}

// snapDestroy destroys the subvolume name in the directory parent.
func snapDestroy(parent, name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
		return fmt.Errorf("invalid subvolume name %q: %w", name, unix.EINVAL)
	}
	var args ioctlVolArgs
	if len(name) > len(args.Name)-1 {
		return ErrNameTooLong
	}
	copy(args.Name[:], name)

	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open parent %s: %w", parent, err)
	}
	defer unix.Close(fd)

	return ioctl(uintptr(fd), iocSnapDestroy, uintptr(unsafe.Pointer(&args)))
}

// removeTree removes the directory at path and its contents through the VFS.
// A read-only subvolume has its flag cleared first.
//
// It never follows symlinks and never enters a mount point: such an entry fails
// the removal with EXDEV. A nested subvolume of the same filesystem is
// destroyed, or emptied and removed. A directory the caller
// owns but may not modify (such as Go's module cache, mode 0555) gets u+rwx
// so its entries can be removed.
func removeTree(path string, ops deleteOps) error {
	if ro, err := ops.getReadOnly(path); err == nil && ro {
		if err := ops.setReadOnly(path, false); err != nil {
			return fmt.Errorf("cannot clear read-only: %w", err)
		}
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("read dir: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return fmt.Errorf("stat: %w", err)
	}
	err = removeContents(fd, path, &st, ops.device(fdPath(fd), &st), ops)
	unix.Close(fd)
	if err != nil {
		return err
	}

	if err := os.Remove(path); err != nil {
		return fmt.Errorf("rmdir: %w", err)
	}
	return nil
}

// ownerAccess is the owner's permission bits removeTree needs on a directory
// to list it and remove its entries.
const ownerAccess = 0o700

// grantOwnerAccess adds u+rwx to the open directory fd (described by st) when
// the caller owns it and lacks some of those bits. It reports whether it
// changed anything.
func grantOwnerAccess(fd int, st *unix.Stat_t) bool {
	if st.Uid != uint32(os.Geteuid()) || st.Mode&ownerAccess == ownerAccess {
		return false
	}
	mode := st.Mode&0o7777 | ownerAccess
	if unix.Fchmod(fd, mode) != nil {
		return false
	}
	st.Mode = st.Mode&^0o7777 | mode
	return true
}

// isPermission reports whether err is a permission failure that more access
// on the containing directory may fix.
func isPermission(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// removeContents removes every entry of the open directory fd, found at path
// and described by st. dev is the device of the directory.
func removeContents(fd int, path string, st *unix.Stat_t, dev uint64, ops deleteOps) error {
	dir := os.NewFile(uintptr(dupFd(fd)), path)
	if dir == nil {
		return fmt.Errorf("read dir %s: %w", path, unix.EBADF)
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return fmt.Errorf("read dir %s: %w", path, err)
	}
	for _, name := range names {
		err := removeAt(fd, path, name, dev, ops)
		if err != nil && isPermission(err) && grantOwnerAccess(fd, st) {
			err = removeAt(fd, path, name, dev, ops)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// dupFd duplicates fd so os.File can own (and close) the copy; -1 on failure.
func dupFd(fd int) int {
	nfd, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1
	}
	return nfd
}

// removeAt removes the entry name of the directory dirFd (at dirPath),
// recursively for a directory, without following symlinks. dev is the device
// of the directory dirFd.
func removeAt(dirFd int, dirPath, name string, dev uint64, ops deleteOps) error {
	p := filepath.Join(dirPath, name)
	var st unix.Stat_t
	if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("remove %s: %w", p, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(dirFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
		return nil
	}
	dev, done, err := crossDevice(dirFd, p, name, &st, dev, ops)
	if err != nil || done {
		return err
	}

	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if isPermission(err) {
		// Not readable: open it for its permissions only, then retry.
		if pfd, perr := unix.Openat(dirFd, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); perr == nil {
			var pst unix.Stat_t
			if unix.Fstat(pfd, &pst) == nil && pst.Ino == st.Ino && pst.Dev == st.Dev &&
				pst.Uid == uint32(os.Geteuid()) && pst.Mode&ownerAccess != ownerAccess {
				// fchmod refuses O_PATH descriptors; go through /proc.
				if unix.Chmod(fmt.Sprintf("/proc/self/fd/%d", pfd), pst.Mode&0o7777|ownerAccess) == nil {
					fd, err = unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				}
			}
			unix.Close(pfd)
		}
	}
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("remove %s: open: %w", p, err)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return fmt.Errorf("remove %s: %w", p, err)
	}
	err = removeContents(fd, p, &st, dev, ops)
	unix.Close(fd)
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(dirFd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove %s: %w", p, err)
	}
	return nil
}

// crossDevice handles the directory entry name of dirFd (at p, described by
// st) when it may sit on another device than its parent's dev. It returns the
// entry's device for the walk to go on with, or done when the entry is gone.
//
// A mount point fails with EXDEV and is left alone. A nested btrfs subvolume of
// the same filesystem is destroyed if the kernel allows it; otherwise the walk
// goes on into it, with its read-only flag cleared, and rmdir removes it once
// empty. Anything else on another device fails with EXDEV.
func crossDevice(dirFd int, p, name string, st *unix.Stat_t, dev uint64, ops deleteOps) (uint64, bool, error) {
	pfd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, true, nil
		}
		return 0, false, fmt.Errorf("remove %s: open: %w", p, err)
	}
	defer unix.Close(pfd)
	var pst unix.Stat_t
	if err := unix.Fstat(pfd, &pst); err != nil {
		return 0, false, fmt.Errorf("remove %s: %w", p, err)
	}
	if pst.Ino != st.Ino || pst.Dev != st.Dev {
		return 0, false, fmt.Errorf("remove %s: changed during removal: %w", p, unix.EAGAIN)
	}
	entry := fdPath(pfd)
	entryDev := ops.device(entry, &pst)
	if entryDev == dev {
		return dev, false, nil
	}

	mounted, err := ops.isMountPoint(entry)
	if err != nil {
		return 0, false, fmt.Errorf("remove %s: check mount: %w", p, err)
	}
	if mounted {
		return 0, false, fmt.Errorf("remove %s: is a mount point: %w", p, unix.EXDEV)
	}
	subvol, err := ops.subvolumeAtFd(pfd, &pst)
	if err != nil {
		return 0, false, fmt.Errorf("remove %s: %w", p, err)
	}
	if !subvol {
		return 0, false, fmt.Errorf("remove %s: on another filesystem: %w", p, unix.EXDEV)
	}

	parent := fdPath(dirFd)
	destroyErr := ops.snapDestroy(parent, name)
	// An unprivileged caller can't destroy a read-only subvolume, nor empty
	// it: clear the flag and ask again.
	if errors.Is(destroyErr, unix.EROFS) {
		if ro, err := ops.getReadOnly(entry); err == nil && ro {
			if err := ops.setReadOnly(entry, false); err != nil {
				return 0, false, fmt.Errorf("remove %s: snap destroy: %w; cannot clear read-only: %w", p, destroyErr, err)
			}
			destroyErr = ops.snapDestroy(parent, name)
		}
	}
	switch {
	case destroyErr == nil:
		return 0, true, nil
	case errors.Is(destroyErr, unix.EPERM), errors.Is(destroyErr, unix.ENOTTY),
		errors.Is(destroyErr, unix.EOPNOTSUPP):
		if ro, err := ops.getReadOnly(entry); err == nil && ro {
			if err := ops.setReadOnly(entry, false); err != nil {
				return 0, false, fmt.Errorf("remove %s: snap destroy: %w; cannot clear read-only: %w", p, destroyErr, err)
			}
		}
		return entryDev, false, nil
	default:
		return 0, false, fmt.Errorf("remove %s: snap destroy: %w", p, destroyErr)
	}
}

// CreateSnapshot creates a CoW snapshot of the source subvolume at dest.
// If readOnly is true, the snapshot is created with the read-only flag set.
func CreateSnapshot(source, dest string, readOnly bool) error {
	parent := filepath.Dir(dest)
	name := filepath.Base(dest)

	if len(name) > subvolNameMax {
		return fmt.Errorf("btrfs: snapshot dest %s: %w", dest, ErrNameTooLong)
	}

	ok, err := IsSubvolume(source)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot: %w", err)
	}
	if !ok {
		return fmt.Errorf("btrfs: snapshot source %s: %w", source, ErrNotSubvolume)
	}

	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("btrfs: snapshot dest %s: %w", dest, ErrExists)
	}

	srcFd, err := unix.Open(source, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open source %s: %w", source, err)
	}
	defer unix.Close(srcFd)

	dstFd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open dest parent %s: %w", parent, err)
	}
	defer unix.Close(dstFd)

	var args ioctlVolArgsV2
	args.Fd = int64(srcFd)
	if readOnly {
		args.Flags = subvolRdonly
	}
	copy(args.Name[:], name)

	if err := ioctl(uintptr(dstFd), iocSnapCreateV2, uintptr(unsafe.Pointer(&args))); err != nil {
		return fmt.Errorf("btrfs: snapshot %s -> %s: %w", source, dest, err)
	}
	return nil
}

// SendArgs builds the `btrfs send` argument list, inserting `-p <parentPath>` when non-empty.
func SendArgs(path, parentPath string) []string {
	if parentPath != "" {
		return []string{"send", "-p", parentPath, path}
	}
	return []string{"send", path}
}

// Send writes a btrfs send stream for the read-only snapshot at path to w.
// The snapshot must be read-only (use CreateSnapshot with readOnly=true).
// Calls `btrfs send` as a subprocess — requires btrfs-progs installed.
// Requires CAP_SYS_ADMIN (for BTRFS_IOC_SEND) and CAP_FOWNER (btrfs-progs
// opens the mount point with O_NOATIME, which requires ownership or CAP_FOWNER).
func Send(path string, w io.Writer) error {
	return SendContext(context.Background(), path, "", w)
}

// SendContext writes a btrfs send stream (incremental from parentPath when non-empty) for path
// to w, honouring ctx cancellation.
func SendContext(ctx context.Context, path, parentPath string, w io.Writer) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("btrfs send %s: %w", path, err)
	}
	args := SendArgs(path, parentPath)
	cmd := exec.CommandContext(ctx, "btrfs", args...)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("btrfs send %s: %w: %s", path, err, stderr.String())
	}
	return nil
}

// Receive reads a btrfs send stream from r and applies it under destDir.
// The received subvolume is created as a child of destDir with the read-only
// flag set and a received_uuid. Use SetReadOnly (ioctl) to clear read-only;
// the btrfs CLI rejects clearing read-only on received subvolumes without -f.
// Calls `btrfs receive` as a subprocess — requires btrfs-progs,
// CAP_SYS_ADMIN, and CAP_FOWNER (or root).
func Receive(destDir string, r io.Reader) error {
	return ReceiveContext(context.Background(), destDir, r)
}

// ReceiveContext reads a btrfs send stream from r and applies it under destDir, honouring ctx.
func ReceiveContext(ctx context.Context, destDir string, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("btrfs receive %s: %w", destDir, err)
	}
	cmd := exec.CommandContext(ctx, "btrfs", "receive", destDir)
	cmd.Stdin = r
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("btrfs receive %s: %w: %s", destDir, err, stderr.String())
	}
	return nil
}

// EnableQuota enables btrfs qgroup quotas on the filesystem containing path.
// This is idempotent — calling it on a filesystem that already has quotas
// enabled returns nil.
// Requires CAP_SYS_ADMIN.
func EnableQuota(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var args ioctlQuotaCtlArgs
	args.Cmd = quotaCtlEnable

	if err := ioctl(uintptr(fd), iocQuotaCtl, uintptr(unsafe.Pointer(&args))); err != nil {
		// EEXIST means quotas are already enabled — idempotent.
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return fmt.Errorf("btrfs: enable quota %s: %w", path, err)
	}
	return nil
}

// SetQuota sets the maximum referenced bytes (disk quota) for the subvolume at path.
// Pass maxBytes=0 to clear the limit (unlimited).
// Quotas must be enabled first with EnableQuota.
// Uses qgroupid=0 which auto-detects the subvolume's qgroup from the fd.
// Requires CAP_SYS_ADMIN.
func SetQuota(path string, maxBytes uint64) error {
	// Qgroup ID 0 means the subvolume of the opened directory.
	return setQgroupLimit(path, 0, maxBytes)
}

// CheckSubvolumeID reports whether id names a subvolume that may be limited by
// ID. That excludes the reserved IDs, among them the top-level tree (5), and
// values with a qgroup level in the upper 16 bits.
func CheckSubvolumeID(id uint64) error {
	if id < firstFreeObjID || id >= 1<<qgroupLevelShift {
		return fmt.Errorf("%w: %d", ErrInvalidSubvolumeID, id)
	}
	return nil
}

// SetQuotaByID is SetQuota for the subvolume subvolID of the filesystem holding
// the directory fsPath, which need not contain the subvolume.
// Requires CAP_SYS_ADMIN.
func SetQuotaByID(fsPath string, subvolID, maxBytes uint64) error {
	if err := CheckSubvolumeID(subvolID); err != nil {
		return err
	}
	ok, err := IsBtrfs(fsPath)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("btrfs: set quota via %s: %w", fsPath, ErrNotBtrfs)
	}
	return setQgroupLimit(fsPath, subvolID, maxBytes)
}

func setQgroupLimit(path string, qgroupID, maxBytes uint64) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var args ioctlQgroupLimitArgs
	args.Qgroupid = qgroupID
	args.Lim.Flags = qgroupLimitMaxRfer

	if maxBytes == 0 {
		// Clear limit: set to max uint64.
		args.Lim.MaxRfer = ^uint64(0)
	} else {
		args.Lim.MaxRfer = maxBytes
	}

	if err := ioctl(uintptr(fd), iocQgroupLimit, uintptr(unsafe.Pointer(&args))); err != nil {
		return fmt.Errorf("btrfs: set quota %s: %w", path, err)
	}
	return nil
}

// getSubvolumeID returns the btrfs subvolume ID for the given path
// using BTRFS_IOC_INO_LOOKUP.
func getSubvolumeID(path string) (uint64, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return 0, fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var args ioctlInoLookupArgs
	args.Objectid = firstFreeObjID

	if err := ioctl(uintptr(fd), iocInoLookup, uintptr(unsafe.Pointer(&args))); err != nil {
		return 0, fmt.Errorf("btrfs: ino lookup %s: %w", path, err)
	}
	return args.Treeid, nil
}

const sysfsBase = "/sys/fs/btrfs"

// readSysfsUint64 reads a uint64 value from a sysfs file.
func readSysfsUint64(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

// GetQuotaUsage returns disk usage and quota limits for the subvolume at path.
// Reads from sysfs (/sys/fs/btrfs/<fsid>/qgroups/) which is world-readable
// and does not require CAP_SYS_ADMIN.
// Quotas must be enabled first with EnableQuota.
// Returns ErrQuotaNotEnabled if quotas are not enabled or the qgroup doesn't exist.
func GetQuotaUsage(path string) (QuotaUsage, error) {
	fsid, err := GetFSID(path)
	if err != nil {
		return QuotaUsage{}, err
	}

	subvolID, err := getSubvolumeID(path)
	if err != nil {
		return QuotaUsage{}, err
	}

	qgroupDir := filepath.Join(sysfsBase, fsid, "qgroups", fmt.Sprintf("0_%d", subvolID))

	if _, err := os.Stat(qgroupDir); err != nil {
		if os.IsNotExist(err) {
			return QuotaUsage{}, ErrQuotaNotEnabled
		}
		return QuotaUsage{}, fmt.Errorf("btrfs: stat qgroup dir: %w", err)
	}

	var usage QuotaUsage

	usage.Referenced, err = readSysfsUint64(filepath.Join(qgroupDir, "referenced"))
	if err != nil {
		return QuotaUsage{}, fmt.Errorf("btrfs: read referenced: %w", err)
	}

	usage.Exclusive, err = readSysfsUint64(filepath.Join(qgroupDir, "exclusive"))
	if err != nil {
		return QuotaUsage{}, fmt.Errorf("btrfs: read exclusive: %w", err)
	}

	usage.MaxReferenced, err = readSysfsUint64(filepath.Join(qgroupDir, "max_referenced"))
	if err != nil {
		return QuotaUsage{}, fmt.Errorf("btrfs: read max_referenced: %w", err)
	}

	usage.MaxExclusive, err = readSysfsUint64(filepath.Join(qgroupDir, "max_exclusive"))
	if err != nil {
		return QuotaUsage{}, fmt.Errorf("btrfs: read max_exclusive: %w", err)
	}

	return usage, nil
}
