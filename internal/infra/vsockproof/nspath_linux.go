// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// VerifyNetNSPath proves that path is C's bind mount: a clean absolute
// path with no symlink in it, opened without following one, an nsfs file
// whose inode is wantIno, in a directory owned by root and closed to group
// and others. It returns the canonical path. strace -y prints a setns fd
// opened from such a file as this path instead of "net:[N]", so
// verify-trace accepts the path only after this check.
func VerifyNetNSPath(p string, wantIno uint64) (string, error) {
	return verifyNetNSPath(p, wantIno, unix.NSFS_MAGIC, 0)
}

// VerifyNetNSPathOwned is VerifyNetNSPath for a directory whose owner ownerOK accepts.
func VerifyNetNSPathOwned(p string, wantIno uint64, ownerOK func(uid uint32) error) (string, error) {
	return checkNetNSPath(p, wantIno, unix.NSFS_MAGIC, ownerOK)
}

func verifyNetNSPath(p string, wantIno uint64, wantFS int64, wantUID uint32) (string, error) {
	return checkNetNSPath(p, wantIno, wantFS, func(uid uint32) error {
		if uid != wantUID {
			return fmt.Errorf("owned by uid %d, not %d", uid, wantUID)
		}
		return nil
	})
}

func checkNetNSPath(p string, wantIno uint64, wantFS int64, ownerOK func(uid uint32) error) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", fmt.Errorf("%w: netns path %q is not clean and absolute", ErrRefused, p)
	}
	if real, err := filepath.EvalSymlinks(p); err != nil || real != p {
		return "", fmt.Errorf("%w: netns path %q is not canonical (%q, %v)", ErrRefused, p, real, err)
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("open netns path: %w", err)
	}
	defer unix.Close(fd)
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return "", err
	}
	if int64(sfs.Type) != wantFS {
		return "", fmt.Errorf("%w: %s is not an nsfs file", ErrRefused, p)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Ino != wantIno {
		return "", fmt.Errorf("%w: %s is net:[%d], want net:[%d]", ErrRefused, p, st.Ino, wantIno)
	}
	dir := filepath.Dir(p)
	var ds unix.Stat_t
	if err := unix.Lstat(dir, &ds); err != nil {
		return "", err
	}
	switch {
	case ds.Mode&unix.S_IFMT != unix.S_IFDIR:
		return "", fmt.Errorf("%w: %s is not a directory", ErrRefused, dir)
	case ds.Mode&0o077 != 0:
		return "", fmt.Errorf("%w: %s is open to group or others (%#o)", ErrRefused, dir, ds.Mode&0o777)
	}
	if err := ownerOK(ds.Uid); err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrRefused, dir, err)
	}
	return p, nil
}
