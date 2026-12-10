// SPDX-License-Identifier: Apache-2.0

// Package caps provides shared Linux capability helpers for minimal setcap helper binaries.
package caps

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// RaiseAmbient promotes a permitted capability to the inheritable and ambient sets so
// an exec'd child binary inherits it without making the main daemon privileged.
func RaiseAmbient(capNum uintptr) error {
	var hdr unix.CapUserHeader
	hdr.Version = unix.LINUX_CAPABILITY_VERSION_3
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}

	word := capNum / 32
	bit := uint32(1 << (capNum % 32))
	if data[word].Permitted&bit == 0 {
		return fmt.Errorf("CAP %d not in permitted set (missing setcap?)", capNum)
	}

	data[word].Inheritable |= bit
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}

	return unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_RAISE, capNum, 0, 0)
}
