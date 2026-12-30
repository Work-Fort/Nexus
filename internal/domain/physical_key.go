// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// PhysicalDeviceKey names the physical device behind hostPath, as a VM's
// device mapping keys it: "char:<maj>:<min>" (or "block:...") when it resolves
// to a device node, so every alias of one node shares one key; else the
// cleaned, symlink-resolved path. CDI names key on themselves.
func PhysicalDeviceKey(hostPath string) string {
	if IsCDIDevice(hostPath) {
		return "cdi:" + hostPath
	}
	p := filepath.Clean(hostPath)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if fi, err := os.Stat(p); err == nil && fi.Mode()&os.ModeDevice != 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			kind := "block"
			if fi.Mode()&os.ModeCharDevice != 0 {
				kind = "char"
			}
			dev := uint64(st.Rdev) //nolint:unconvert // Rdev's type differs by platform
			major := ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)
			minor := (dev & 0xff) | ((dev >> 12) & 0xffffff00)
			return fmt.Sprintf("%s:%d:%d", kind, major, minor)
		}
	}
	return "path:" + p
}
