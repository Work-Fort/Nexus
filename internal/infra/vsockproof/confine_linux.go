// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func closeFd(fd int) { _ = unix.Close(fd) }

// openRootDir opens the netns root through helperroots (no symlinks, beneath
// an allowed root). With create, missing components between the allowed
// NetNS root and the netns root are made 0700; a missing NetNS root itself
// (e.g. /run/nexus/netns on a fresh boot) is made 0700 only when its parent
// is beneath an allowed Storage root such as /run/nexus (Roots.Parent).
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
	base, ok := netnsBase(hr, root)
	if !ok {
		return -1, err
	}
	if bfd, berr := hr.Open(base, unix.O_PATH|unix.O_DIRECTORY, false); berr == nil {
		closeFd(bfd)
	} else if errors.Is(berr, unix.ENOENT) {
		if err := r.createBase(base); err != nil {
			return -1, err
		}
	} else {
		return -1, berr
	}
	rel, _ := filepath.Rel(base, root)
	cur := base
	if rel != "." {
		for _, part := range strings.Split(rel, "/") {
			cur = filepath.Join(cur, part)
			pfd, name, err := hr.OpenParent(cur)
			if err != nil {
				return -1, err
			}
			err = unix.Mkdirat(pfd, name, 0o700)
			closeFd(pfd)
			if err != nil && !errors.Is(err, unix.EEXIST) {
				return -1, fmt.Errorf("vsockproof: mkdir %s: %w", cur, err)
			}
		}
	}
	return hr.Open(root, unix.O_PATH|unix.O_DIRECTORY, false)
}

// netnsBase returns the allowed NetNS root that holds path.
func netnsBase(hr *helperroots.Roots, path string) (string, bool) {
	for _, rt := range hr.List() {
		if path == rt.Path || strings.HasPrefix(path, rt.Path+"/") {
			return rt.Path, true
		}
	}
	return "", false
}

// createBase makes a missing NetNS root 0700 through the Storage roots, so it
// is only ever created beneath a directory Nexus already owns.
func (r Roots) createBase(base string) error {
	parent := r.Parent
	if parent == nil {
		var err error
		if parent, err = helperroots.Load(helperroots.Storage); err != nil {
			return err
		}
	}
	pfd, name, err := parent.OpenParent(base)
	if err != nil {
		return fmt.Errorf("vsockproof: netns root %s is missing and its parent is not an allowed root: %w", base, err)
	}
	defer closeFd(pfd)
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("vsockproof: mkdir %s: %w", base, err)
	}
	return nil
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
