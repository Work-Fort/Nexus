// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ResolveCgroup resolves a cgroup path below the cgroup v2 root to its match
// using stat, which returns the cgroup's ID (its directory inode).
func ResolveCgroup(p string, stat func(rel string) (uint64, error)) (CgroupMatch, error) {
	norm, err := domain.NormalizeCgroupPath(p)
	if err != nil {
		return CgroupMatch{}, err
	}
	id, err := stat(norm)
	if err != nil {
		return CgroupMatch{}, err
	}
	return CgroupMatch{Path: norm, Level: uint32(strings.Count(norm, "/") + 1), ID: id}, nil
}
