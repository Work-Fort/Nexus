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
// Usage:
//
//	nexus-btrfs send [-p <parent>] <subvolume-path> — write send stream to stdout
//	nexus-btrfs receive <dest-dir>          — read send stream from stdin
//	nexus-btrfs set-readonly <path> <bool>  — set/clear read-only flag
package main

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/caps"
)

func main() {
	runtime.LockOSThread()

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: nexus-btrfs <send|receive|set-readonly> ...\n")
		os.Exit(1)
	}

	// Raise caps as ambient so the exec'd btrfs binary inherits them.
	for _, capNum := range []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_FOWNER} {
		if err := caps.RaiseAmbient(capNum); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-btrfs: raise ambient cap: %v\n", err)
			os.Exit(1)
		}
	}

	subcmd := os.Args[1]
	switch subcmd {
	case "send":
		switch {
		case len(os.Args) == 3:
			execBtrfs("send", os.Args[2])
		case len(os.Args) == 5 && os.Args[2] == "-p":
			execBtrfs("send", "-p", os.Args[3], os.Args[4])
		default:
			fmt.Fprintf(os.Stderr, "usage: nexus-btrfs send [-p <parent>] <subvolume-path>\n")
			os.Exit(1)
		}

	case "receive":
		if len(os.Args) != 3 {
			fmt.Fprintf(os.Stderr, "usage: nexus-btrfs receive <dest-dir>\n")
			os.Exit(1)
		}
		execBtrfs("receive", os.Args[2])

	case "set-readonly":
		if len(os.Args) != 4 {
			fmt.Fprintf(os.Stderr, "usage: nexus-btrfs set-readonly <path> <true|false>\n")
			os.Exit(1)
		}
		execBtrfs("property", "set", os.Args[2], "ro", os.Args[3])

	default:
		fmt.Fprintf(os.Stderr, "nexus-btrfs: unknown command %q\n", subcmd)
		os.Exit(1)
	}
}

// execBtrfs replaces the current process with `btrfs <args...>`.
func execBtrfs(args ...string) {
	// Only a root-owned btrfs from a system directory: never the caller's PATH, which
	// would let any member of the helper group run its own program with these caps.
	btrfsPath, err := caps.FindTrusted("/usr/bin/btrfs", "/usr/sbin/btrfs", "/bin/btrfs", "/sbin/btrfs")
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-btrfs: no trusted btrfs binary: %v\n", err)
		os.Exit(1)
	}
	argv := append([]string{"btrfs"}, args...)
	env := []string{"PATH=" + caps.SafePath, "LC_ALL=C"}
	if err := unix.Exec(btrfsPath, argv, env); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-btrfs: exec btrfs: %v\n", err)
		os.Exit(1)
	}
}
