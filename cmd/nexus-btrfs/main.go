// SPDX-License-Identifier: Apache-2.0

// nexus-btrfs is a minimal helper that runs btrfs send/receive with
// elevated privileges. It requires CAP_SYS_ADMIN and CAP_FOWNER (via
// setcap) so that the main nexus daemon can remain unprivileged. It
// raises both as ambient capabilities and execs the btrfs binary directly.
//
// CAP_SYS_ADMIN is needed for BTRFS_IOC_SEND and BTRFS_IOC_SET_RECEIVED_SUBVOL.
// CAP_FOWNER is needed because btrfs-progs opens the mount point with
// O_NOATIME, which requires ownership or CAP_FOWNER.
//
// Every path must be a directory Nexus owns or beneath one (see package
// helperroots). Each is opened without following symlinks before any
// capability is raised, and btrfs is handed /proc/self/fd/<n>, so it acts on
// the directory that was checked. btrfs is run from a fixed system directory
// with a fixed environment, never from the caller's $PATH.
//
// Usage:
//
//	nexus-btrfs send [-p <parent>] <subvolume-path> — write send stream to stdout
//	nexus-btrfs receive <dest-dir>          — read send stream from stdin
//	nexus-btrfs set-readonly <path> <bool>  — set/clear read-only flag
//	nexus-btrfs delete <subvolume-path>     — destroy a subvolume (see delete.go)
//
// delete does not exec btrfs: the helper issues BTRFS_IOC_SNAP_DESTROY itself
// with its own CAP_SYS_ADMIN, on the parent directory it opened and checked.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/caps"
	"github.com/Work-Fort/Nexus/internal/helperroots"
)

// btrfsCandidates are where btrfs is looked for, in order. Only a root-owned
// btrfs from a system directory is run: never the caller's PATH, which would
// let any member of the helper group run its own program with these caps.
var btrfsCandidates = []string{"/usr/bin/btrfs", "/usr/sbin/btrfs", "/bin/btrfs", "/sbin/btrfs"}

// safeEnv is the whole environment btrfs runs with.
var safeEnv = []string{"PATH=" + caps.SafePath, "LC_ALL=C"}

func main() {
	runtime.LockOSThread()

	roots, err := helperroots.Load(helperroots.Storage)
	if err != nil {
		fail(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "delete" {
		if err := runDelete(roots, os.Args[2:]); err != nil {
			fail(err)
		}
		return
	}
	argv, fds, err := buildArgs(roots, os.Args[1:])
	if err != nil {
		fail(err)
	}
	btrfsPath, err := caps.FindTrusted(btrfsCandidates...)
	if err != nil {
		closeAll(fds)
		fail(fmt.Errorf("no trusted btrfs binary: %w", err))
	}

	// Raise caps as ambient so the exec'd btrfs binary inherits them.
	for _, capNum := range []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_FOWNER} {
		if err := caps.RaiseAmbient(capNum); err != nil {
			closeAll(fds)
			fail(fmt.Errorf("raise ambient cap: %w", err))
		}
	}
	if err := unix.Exec(btrfsPath, append([]string{"btrfs"}, argv...), safeEnv); err != nil {
		closeAll(fds)
		fail(fmt.Errorf("exec btrfs: %w", err))
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "nexus-btrfs: %v\n", err)
	os.Exit(1)
}

func closeAll(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

// buildArgs checks args and opens every path they name, returning the btrfs
// arguments (naming the paths as /proc/self/fd/<n>) and the open fds, which
// stay open across exec. On error no fd is left open.
func buildArgs(roots *helperroots.Roots, args []string) (argv []string, fds []int, err error) {
	open := func(path string) (string, error) {
		fd, err := roots.Open(path, unix.O_PATH|unix.O_DIRECTORY, true)
		if err != nil {
			return "", err
		}
		fds = append(fds, fd)
		return helperroots.FdDirPath(fd), nil
	}
	defer func() {
		if err != nil {
			closeAll(fds)
			fds = nil
		}
	}()
	if len(args) == 0 {
		return nil, nil, errors.New("usage: nexus-btrfs <send|receive|set-readonly|delete> ...")
	}
	switch args[0] {
	case "send":
		switch {
		case len(args) == 2:
			p, err := open(args[1])
			if err != nil {
				return nil, fds, err
			}
			return []string{"send", p}, fds, nil
		case len(args) == 4 && args[1] == "-p":
			parent, err := open(args[2])
			if err != nil {
				return nil, fds, err
			}
			p, err := open(args[3])
			if err != nil {
				return nil, fds, err
			}
			return []string{"send", "-p", parent, p}, fds, nil
		}
		return nil, fds, errors.New("usage: nexus-btrfs send [-p <parent>] <subvolume-path>")
	case "receive":
		if len(args) != 2 {
			return nil, fds, errors.New("usage: nexus-btrfs receive <dest-dir>")
		}
		p, err := open(args[1])
		if err != nil {
			return nil, fds, err
		}
		return []string{"receive", p}, fds, nil
	case "set-readonly":
		if len(args) != 3 || (args[2] != "true" && args[2] != "false") {
			return nil, fds, errors.New("usage: nexus-btrfs set-readonly <path> <true|false>")
		}
		p, err := open(args[1])
		if err != nil {
			return nil, fds, err
		}
		return []string{"property", "set", p, "ro", args[2]}, fds, nil
	}
	return nil, fds, fmt.Errorf("unknown command %q", args[0])
}
