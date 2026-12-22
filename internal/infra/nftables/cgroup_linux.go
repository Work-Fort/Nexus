// SPDX-License-Identifier: Apache-2.0
//go:build linux

package nftables

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const cgroupRoot = "/sys/fs/cgroup"

// statCgroupID returns the cgroup v2 ID (directory inode) of rel below the root.
func statCgroupID(rel string) (uint64, error) {
	fi, err := os.Stat(filepath.Join(cgroupRoot, rel))
	if err != nil {
		return 0, fmt.Errorf("stat cgroup %q: %w", rel, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return 0, fmt.Errorf("cgroup %q is not a directory", rel)
	}
	return st.Ino, nil
}

// readSelfCgroup returns this process's cgroup v2 path below the root.
func readSelfCgroup() (string, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return strings.Trim(p, "/"), nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 entry in /proc/self/cgroup")
}
