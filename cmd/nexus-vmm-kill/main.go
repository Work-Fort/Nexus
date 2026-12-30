// SPDX-License-Identifier: Apache-2.0

// nexus-vmm-kill force-kills the hypervisor of a Kata sandbox whose guest no
// longer answers, so containerd's shim can reap the sandbox. The hypervisor
// runs as root; this helper carries cap_kill+ep (via setcap) so that the main
// nexus daemon can remain unprivileged.
//
// It only ever kills a root process whose comm, argv[0] and (when readable)
// executable are a Kata hypervisor (QEMU, Cloud Hypervisor or Firecracker)
// and whose arguments name the sandbox with a Kata marker (sandbox-<id>,
// /run/vc/vm/<id>/, ...). It tries <pid> first; if that is not the
// hypervisor (a Kata task's PID may be the shim's) or is 0, it scans /proc.
// Every candidate is pinned with a pidfd before it is checked, so a reused
// PID is never signalled.
//
// Usage:
//
//	nexus-vmm-kill <pid|0> <sandbox-id>
//
// A hypervisor that is already gone is success.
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
		fmt.Fprintln(os.Stderr, "usage: nexus-vmm-kill <pid|0> <sandbox-id>")
		os.Exit(2)
	}
	pid, err := strconv.Atoi(os.Args[1])
	if err != nil || pid < 0 {
		fail(fmt.Errorf("invalid pid %q", os.Args[1]))
	}
	killed, err := vmmkill.Reclaim("/proc", pid, os.Args[2], pin)
	if err != nil {
		fail(err)
	}
	for _, p := range killed {
		fmt.Printf("killed %d\n", p)
	}
}

// pin opens a pidfd for pid.
func pin(pid int) (func() error, func(), error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil, nil, os.ErrNotExist
	}
	if err != nil {
		return nil, nil, err
	}
	kill := func() error {
		err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		if errors.Is(err, unix.ESRCH) {
			return os.ErrNotExist
		}
		return err
	}
	return kill, func() { _ = unix.Close(fd) }, nil
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "nexus-vmm-kill: %v\n", err)
	os.Exit(1)
}
