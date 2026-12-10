// SPDX-License-Identifier: Apache-2.0

// nexus-dns is a minimal helper that raises CAP_NET_BIND_SERVICE and execs
// the CoreDNS binary. It requires cap_net_bind_service+ep via setcap so that
// the main nexus daemon can remain unprivileged.
//
// Usage:
//
//	nexus-dns <coredns-binary> [args...]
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
		fmt.Fprintf(os.Stderr, "usage: nexus-dns <coredns-binary> [args...]\n")
		os.Exit(1)
	}

	binPath := os.Args[1]
	if _, err := os.Stat(binPath); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns: binary not found: %s\n", binPath)
		os.Exit(1)
	}

	if err := caps.RaiseAmbient(unix.CAP_NET_BIND_SERVICE); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns: %v\n", err)
		os.Exit(1)
	}

	// Replace this process with coredns.
	args := os.Args[1:] // ["coredns", "-conf", "...", ...]
	if err := unix.Exec(binPath, args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns: exec %s: %v\n", binPath, err)
		os.Exit(1)
	}
}
