// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// PidfdSocketDomain returns the address family (SO_DOMAIN) of fd in pid by
// duplicating it with pidfd_open + pidfd_getfd. It needs ptrace access to
// pid (root). The duplicate is closed before returning.
func PidfdSocketDomain(pid, fd int) (int, error) {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return 0, fmt.Errorf("pidfd_open: %w", err)
	}
	defer unix.Close(pidfd)
	dup, err := unix.PidfdGetfd(pidfd, fd, 0)
	if err != nil {
		return 0, fmt.Errorf("pidfd_getfd: %w", err)
	}
	defer unix.Close(dup)
	d, err := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil {
		return 0, fmt.Errorf("getsockopt SO_DOMAIN: %w", err)
	}
	return d, nil
}

// ReadNetNSUnixTable returns /proc/net/unix as seen from inside nsFD.
func ReadNetNSUnixTable(nsFD *os.File) ([]byte, error) {
	var b []byte
	err := InNetNS(nsFD, func() error {
		var err error
		b, err = os.ReadFile("/proc/thread-self/net/unix")
		return err
	})
	return b, err
}
