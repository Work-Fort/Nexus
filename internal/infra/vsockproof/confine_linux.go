// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"os"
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
//
// With OwnerOnly the netns root itself must belong to the calling user and be closed to
// everyone else.
func (r Roots) openRootDir(create bool) (int, error) {
	fd, err := r.openRoot(create)
	if err != nil || !r.OwnerOnly {
		return fd, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		closeFd(fd)
		return -1, err
	}
	if st.Uid != uint32(os.Getuid()) || st.Mode&0o077 != 0 {
		closeFd(fd)
		return -1, fmt.Errorf("%w: netns root %s must be owned by uid %d and closed to group and others (uid %d, mode %#o)",
			ErrRefused, r.netnsRoot(), os.Getuid(), st.Uid, st.Mode&0o777)
	}
	return fd, nil
}

func (r Roots) openRoot(create bool) (int, error) {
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

// unmountAndRemoveAt detaches the nsfs mount on dirFd/name, if any, and unlinks the plain file
// it sat on, never following symlinks. Anything else found there is left in place.
func unmountAndRemoveAt(dirFd int, name string) error {
	fd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vsockproof: open %s: %w", name, err)
	}
	defer closeFd(fd)
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return fmt.Errorf("vsockproof: statfs %s: %w", name, err)
	}
	if int64(sfs.Type) == unix.NSFS_MAGIC {
		if err := unix.Unmount(helperroots.FdPath(fd), unix.MNT_DETACH); err != nil &&
			!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("vsockproof: unmount %s: %w", name, err)
		}
	}
	var dst, st unix.Stat_t
	if err := unix.Fstat(dirFd, &dst); err != nil {
		return fmt.Errorf("vsockproof: stat netns root: %w", err)
	}
	if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("vsockproof: stat %s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != dst.Dev {
		return fmt.Errorf("%w: %s is neither a namespace mount nor a plain file; left in place", ErrRefused, name)
	}
	if err := unix.Unlinkat(dirFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("vsockproof: remove %s: %w", name, err)
	}
	return nil
}

// OpenGeneration opens the live child netns bind-mounted for generation, confined beneath the
// root and without following symlinks. Anything but an nsfs file is refused.
func (r Roots) OpenGeneration(generation string) (*os.File, error) {
	path, err := r.NSPath(generation)
	if err != nil {
		return nil, err
	}
	dirFd, err := r.openRootDir(false)
	if err != nil {
		return nil, err
	}
	defer closeFd(dirFd)
	fd, err := unix.Openat(dirFd, generation, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("vsockproof: open child netns of %s: %w", generation, err)
	}
	f := os.NewFile(uintptr(fd), path)
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		_ = f.Close()
		return nil, err
	}
	if int64(sfs.Type) != unix.NSFS_MAGIC {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s is not an nsfs file", ErrRefused, path)
	}
	return f, nil
}

// removeGeneration tears down path (a validated NSPath) and its gate mount through helperroots.
func (r Roots) removeGeneration(path string) error {
	dirFd, err := r.openRootDir(false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer closeFd(dirFd)
	name := filepath.Base(path)
	return errors.Join(removeGateAt(dirFd, name+gateSuffix), unmountAndRemoveAt(dirFd, name))
}
