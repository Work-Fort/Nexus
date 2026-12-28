// SPDX-License-Identifier: Apache-2.0

// nexus-netns is a minimal helper that creates or deletes persistent network
// namespaces. It requires CAP_SYS_ADMIN (via setcap) so that the main nexus
// daemon can remain unprivileged.
//
// <path> must name an entry in a Nexus network namespace directory (see
// package helperroots). Its directory is opened without following symlinks;
// create makes the file with O_EXCL|O_NOFOLLOW and bind-mounts onto that very
// file, and delete unmounts only an nsfs mount found there.
//
// Usage:
//
//	nexus-netns create <path>   — create a netns and bind-mount it at <path>
//	nexus-netns delete <path>   — unmount and remove the netns at <path>
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

// Replaced in tests, which cannot unshare or mount.
var (
	bindNetNS = func(target string) error {
		errCh := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			// No UnlockOSThread — the thread exits with the goroutine,
			// keeping the caller's namespace untouched.
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				errCh <- fmt.Errorf("unshare: %w", err)
				return
			}
			src := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
			if err := unix.Mount(src, target, "none", unix.MS_BIND, ""); err != nil {
				errCh <- fmt.Errorf("bind mount: %w", err)
				return
			}
			errCh <- nil
		}()
		return <-errCh
	}
	unmount = func(target string) error { return unix.Unmount(target, unix.MNT_DETACH) }
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: nexus-netns <create|delete> <path>\n")
		os.Exit(1)
	}
	cmd, nsPath := os.Args[1], os.Args[2]
	roots, err := helperroots.Load(helperroots.NetNS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cmd, err)
		os.Exit(1)
	}
	switch cmd {
	case "create":
		err = createNetNS(roots, nsPath)
	case "delete":
		err = deleteNetNS(roots, nsPath)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func createNetNS(roots *helperroots.Roots, nsPath string) error {
	dirFd, name, err := roots.OpenParent(nsPath)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirFd) }()
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o444)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := bindNetNS(helperroots.FdPath(fd)); err != nil {
		removeIfSame(dirFd, name, fd)
		return err
	}
	return nil
}

// removeIfSame unlinks name in dirFd only while it is still the file fd
// refers to.
func removeIfSame(dirFd int, name string, fd int) {
	var want, got unix.Stat_t
	if unix.Fstat(fd, &want) != nil {
		return
	}
	if unix.Fstatat(dirFd, name, &got, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return
	}
	if got.Dev == want.Dev && got.Ino == want.Ino {
		_ = unix.Unlinkat(dirFd, name, 0)
	}
}

func deleteNetNS(roots *helperroots.Roots, nsPath string) error {
	dirFd, name, err := roots.OpenParent(nsPath)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirFd) }()
	fd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()

	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return fmt.Errorf("statfs: %w", err)
	}
	if int64(sfs.Type) == unix.NSFS_MAGIC {
		if err := unmount(helperroots.FdPath(fd)); err != nil {
			return fmt.Errorf("unmount: %w", err)
		}
	} else if err := checkStale(dirFd, fd); err != nil {
		return fmt.Errorf("%s: %w", nsPath, err)
	}
	// Only the plain file the bind mount sat on is removed.
	var dst, st unix.Stat_t
	if err := unix.Fstat(dirFd, &dst); err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("stat: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != dst.Dev {
		return fmt.Errorf("%s: not a plain file after unmount; left in place", nsPath)
	}
	if err := unix.Unlinkat(dirFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}

// checkStale accepts what a failed create can leave: a plain file on the
// directory's own filesystem, not a mount point. Anything else is refused.
func checkStale(dirFd, fd int) error {
	var dst, st unix.Stat_t
	if err := unix.Fstat(dirFd, &dst); err != nil {
		return err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != dst.Dev {
		return errors.New("not a network namespace (nsfs) mount; refusing to unmount or remove it")
	}
	return nil
}
