// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func closeFd(fd int) { _ = unix.Close(fd) }

// openRootDir opens the netns root through helperroots (no symlinks, beneath
// an allowed root). With create, a missing last component is made 0700.
func (r Roots) openRootDir(create bool) (int, error) {
	hr, err := r.confine()
	if err != nil {
		return -1, err
	}
	root := r.netnsRoot()
	fd, err := hr.Open(root, unix.O_PATH|unix.O_DIRECTORY, false)
	if err == nil || !create || !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	pfd, name, err := hr.OpenParent(root)
	if err != nil {
		return -1, err
	}
	defer closeFd(pfd)
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, fmt.Errorf("vsockproof: mkdir %s: %w", root, err)
	}
	return hr.Open(root, unix.O_PATH|unix.O_DIRECTORY, false)
}

// createMountPoint creates the empty file a generation's netns is bound on,
// confined beneath the root. It returns the root dir fd and the file name.
func (r Roots) createMountPoint(path string) (int, string, error) {
	dirFd, err := r.openRootDir(true)
	if err != nil {
		return -1, "", err
	}
	name := filepath.Base(path)
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		closeFd(dirFd)
		return -1, "", fmt.Errorf("vsockproof: create mount point: %w", err)
	}
	closeFd(fd)
	return dirFd, name, nil
}

// unmountAndRemoveAt detaches any mount on dirFd/name and unlinks it, never
// following symlinks.
func unmountAndRemoveAt(dirFd int, name string) error {
	fd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vsockproof: open %s: %w", name, err)
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err == nil && int64(sfs.Type) == unix.NSFS_MAGIC {
		if err := unix.Unmount(helperroots.FdPath(fd), unix.MNT_DETACH); err != nil &&
			!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
			closeFd(fd)
			return fmt.Errorf("vsockproof: unmount %s: %w", name, err)
		}
	}
	closeFd(fd)
	if err := unix.Unlinkat(dirFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("vsockproof: remove %s: %w", name, err)
	}
	return nil
}

// removeGeneration tears down path (a validated NSPath) through helperroots.
func (r Roots) removeGeneration(path string) error {
	dirFd, err := r.openRootDir(false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer closeFd(dirFd)
	return unmountAndRemoveAt(dirFd, filepath.Base(path))
}
