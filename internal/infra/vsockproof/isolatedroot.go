// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// isolatedDir is the directory of isolated child namespaces beneath a NetNS root.
const isolatedDir = "isolated"

// UserIsolatedNetNSRoot is where a daemon of a personal install (one that runs as uid)
// bind-mounts the child namespaces of its isolated sandboxes.
func UserIsolatedNetNSRoot(uid uint32) string {
	return filepath.Join("/run/user", strconv.FormatUint(uint64(uid), 10), "nexus/netns", isolatedDir)
}

// IsolatedRoot is a directory that may hold isolated child namespaces.
type IsolatedRoot struct {
	Dir string
	// UID is the only allowed owner besides root when PerUser is set.
	UID     uint32
	PerUser bool
}

// ParseIsolatedRoot accepts exactly the directories isolated child namespaces may be in:
// IsolatedNetNSRoot, UserIsolatedNetNSRoot of some user, and, for each NetNS root in listed
// (the operator's root-owned allowlist), that root or its "isolated" directory. The setcap
// helper creates namespaces nowhere else, and the isolated shim joins one from nowhere else.
func ParseIsolatedRoot(dir string, listed []string) (IsolatedRoot, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return IsolatedRoot{}, fmt.Errorf("%w: netns root %q is not a clean absolute path", ErrRefused, dir)
	}
	if dir == IsolatedNetNSRoot || slices.Contains(listed, dir) ||
		filepath.Base(dir) == isolatedDir && slices.Contains(listed, filepath.Dir(dir)) {
		return IsolatedRoot{Dir: dir}, nil
	}
	if rest, ok := strings.CutPrefix(dir, "/run/user/"); ok {
		name, _, _ := strings.Cut(rest, "/")
		if uid, err := strconv.ParseUint(name, 10, 32); err == nil && UserIsolatedNetNSRoot(uint32(uid)) == dir {
			return IsolatedRoot{Dir: dir, UID: uint32(uid), PerUser: true}, nil
		}
	}
	return IsolatedRoot{}, fmt.Errorf("%w: %s is not an isolated netns root", ErrRefused, dir)
}
