// SPDX-License-Identifier: Apache-2.0

// nexus-vmm-kill force-kills the hypervisor of a Kata sandbox whose guest no
// longer answers, so containerd's shim can reap the sandbox. The hypervisor
// runs as root; this helper carries cap_kill+ep (via setcap) so that the main
// nexus daemon can remain unprivileged.
//
// It only ever kills a process whose executable is a Kata hypervisor (QEMU,
// Cloud Hypervisor or Firecracker) and whose arguments name the sandbox. It
// holds a pidfd while checking, so a reused PID is never signalled.
//
// Usage:
//
//	nexus-vmm-kill <pid> <sandbox-id>
//
// A process that is already gone is success.
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/vmmkill"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: nexus-vmm-kill <pid> <sandbox-id>")
		os.Exit(2)
	}
	pid, err := strconv.Atoi(os.Args[1])
	if err != nil || pid <= 1 {
		fail(fmt.Errorf("invalid pid %q", os.Args[1]))
	}
	if err := run(pid, os.Args[2]); err != nil {
		fail(err)
	}
}

func run(pid int, id string) error {
	// Pin the process first: if it exits and its PID is reused while we
	// check, the signal goes to the pinned (gone) process, not the new one.
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	defer unix.Close(fd) //nolint:errcheck // read-only fd

	if err := vmmkill.Check("/proc", pid, id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("kill %d: %w", pid, err)
	}
	return nil
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "nexus-vmm-kill: %v\n", err)
	os.Exit(1)
}
