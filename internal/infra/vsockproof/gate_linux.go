// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

const (
	// GateName is the file name of the pinned gate binary.
	GateName = "nexus-isolated-gate"
	// gateSuffix makes the name of a generation's gate directory. A generation has no dot, so
	// it can never be another generation's namespace.
	gateSuffix = ".gate"
)

// GateDir is the directory holding the read-only gate mount of the generation whose namespace
// is at nsPath.
func GateDir(nsPath string) string { return nsPath + gateSuffix }

// GatePath returns where BindGate mounts the gate of a generation.
func (r Roots) GatePath(generation string) (string, error) {
	p, err := r.NSPath(generation)
	if err != nil {
		return "", err
	}
	return filepath.Join(GateDir(p), GateName), nil
}

// CheckGateFile requires the pinned gate at path to be a regular file, not a symlink, that
// belongs to owner (root, outside tests) and that nobody else may write.
func CheckGateFile(path string, owner uint32) error {
	fd, err := openGateFile(path, owner)
	if err == nil {
		closeFd(fd)
	}
	return err
}

func openGateFile(path string, owner uint32) (int, error) {
	if !cleanNonRootAbs(path) || filepath.Base(path) != GateName {
		return -1, fmt.Errorf("%w: %q is not a gate path", ErrRefused, path)
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open pinned gate: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		closeFd(fd)
		return -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0o022 != 0 {
		closeFd(fd)
		return -1, fmt.Errorf("%w: the pinned gate must be a regular file of uid %d that only it can write (uid %d, mode %#o)",
			ErrRefused, owner, st.Uid, st.Mode)
	}
	return fd, nil
}

// BindGate mounts the pinned gate at source read-only for a generation and returns the path.
// The mount is made read-only while it is still detached, so it is never visible writable.
// Teardown removes it.
func (r Roots) BindGate(generation, source string) (string, error) {
	return r.bindGate(generation, source, 0)
}

func (r Roots) bindGate(generation, source string, owner uint32) (path string, err error) {
	if path, err = r.GatePath(generation); err != nil {
		return "", err
	}
	src, err := openGateFile(source, owner)
	if err != nil {
		return "", err
	}
	defer closeFd(src)
	tree, err := unix.OpenTree(src, "", unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return "", fmt.Errorf("clone gate mount: %w", err)
	}
	defer closeFd(tree)
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &unix.MountAttr{
		Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV}); err != nil {
		return "", fmt.Errorf("make gate mount read-only: %w", err)
	}
	root, err := r.openRootDir(true)
	if err != nil {
		return "", err
	}
	defer closeFd(root)
	name := generation + gateSuffix
	if err := unix.Mkdirat(root, name, 0o700); err != nil {
		return "", fmt.Errorf("create gate directory: %w", err)
	}
	defer func() {
		if err != nil {
			path, err = "", errors.Join(err, removeGateAt(root, name))
		}
	}()
	dir, err := unix.Openat(root, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer closeFd(dir)
	mp, err := unix.Openat(dir, GateName, unix.O_RDONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create gate mount point: %w", err)
	}
	defer closeFd(mp)
	if err := unix.MoveMount(tree, "", mp, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return "", fmt.Errorf("attach gate mount: %w", err)
	}
	return path, verifyGateMount(dir, src)
}

// verifyGateMount requires the gate in dir to be the file src on a read-only mount.
func verifyGateMount(dir, src int) error {
	fd, err := unix.Openat(dir, GateName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer closeFd(fd)
	var want, got unix.Stat_t
	var fs unix.Statfs_t
	if err := errors.Join(unix.Fstat(src, &want), unix.Fstat(fd, &got), unix.Fstatfs(fd, &fs)); err != nil {
		return err
	}
	if got.Dev != want.Dev || got.Ino != want.Ino || fs.Flags&unix.ST_RDONLY == 0 {
		return fmt.Errorf("%w: the gate mount is not a read-only mount of the pinned gate", ErrRefused)
	}
	return nil
}

// VerifyGateBind requires path to be a read-only mount of the same file as source.
func VerifyGateBind(path, source string) error {
	src, err := unix.Open(source, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open pinned gate: %w", err)
	}
	defer closeFd(src)
	dir, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open gate directory: %w", err)
	}
	defer closeFd(dir)
	return verifyGateMount(dir, src)
}

// maxGateMounts bounds how many stacked mounts removeGateAt detaches.
const maxGateMounts = 8

// removeGateAt unmounts and removes the gate directory name in root, never following symlinks.
// Anything but the plain mount point in it is left in place and reported.
func removeGateAt(root int, name string) error {
	dir, err := unix.Openat(root, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open gate directory: %w", err)
	}
	defer closeFd(dir)
	for i := 0; ; i++ {
		mounted, err := detachGate(dir)
		if err != nil {
			return err
		}
		if !mounted {
			break
		}
		if i == maxGateMounts {
			return fmt.Errorf("%w: the gate is still mounted", ErrRefused)
		}
	}
	if err := unix.Unlinkat(dir, GateName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove gate mount point: %w", err)
	}
	if err := unix.Unlinkat(root, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove gate directory: %w", err)
	}
	return nil
}

// detachGate detaches the topmost mount on the gate in dir and reports whether there was one.
func detachGate(dir int) (bool, error) {
	fd, err := unix.Openat(dir, GateName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open gate mount: %w", err)
	}
	defer closeFd(fd)
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_TYPE, &stx); err != nil {
		return false, fmt.Errorf("stat gate mount: %w", err)
	}
	if stx.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return false, fmt.Errorf("%w: the kernel does not report mount roots", ErrRefused)
	}
	if stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return false, nil
	}
	if err := unix.Unmount(helperroots.FdPath(fd), unix.MNT_DETACH); err != nil {
		return false, fmt.Errorf("unmount gate: %w", err)
	}
	return true, nil
}

// OwnedDirPath returns the kernel's path of the open directory f, which must belong to the
// calling user and still exist there. A caller proves with the descriptor that it holds that
// directory, instead of naming a path.
func OwnedDirPath(f *os.File) (string, error) {
	var st, now unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", fmt.Errorf("%w: directory descriptor: %w", ErrRefused, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Getuid()) {
		return "", fmt.Errorf("%w: the descriptor is not a directory of uid %d", ErrRefused, os.Getuid())
	}
	p, err := os.Readlink(helperroots.FdPath(int(f.Fd())))
	if err != nil {
		return "", fmt.Errorf("%w: directory descriptor: %w", ErrRefused, err)
	}
	if !cleanNonRootAbs(p) {
		return "", fmt.Errorf("%w: the directory descriptor has no path", ErrRefused)
	}
	// A removed directory reads as "<path> (deleted)", which does not exist.
	if err := unix.Lstat(p, &now); err != nil || now.Dev != st.Dev || now.Ino != st.Ino {
		return "", fmt.Errorf("%w: the directory is no longer at its path", ErrRefused)
	}
	return p, nil
}
