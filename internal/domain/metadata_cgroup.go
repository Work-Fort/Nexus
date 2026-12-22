// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// DefaultWorkloadCgroups are the cgroup v2 paths (relative to the cgroup root)
// whose sockets are blocked from the instance metadata addresses in the output
// hook. The daemon's own cgroup is never one of them.
var DefaultWorkloadCgroups = []string{"nexus.slice"}

// EngineSlice is the systemd slice engines start in under the user manager
// (systemd-run --user --slice). Rootless Podman's network helper (pasta or
// slirp4netns) sends from that unit's cgroup in the host netns, so the slice is
// one of the metadata-blocked workload cgroups.
const EngineSlice = "nexus.slice"

// UserEngineCgroup is the cgroup v2 path (below the root) of EngineSlice in the
// user manager of uid.
func UserEngineCgroup(uid int) string {
	return fmt.Sprintf("user.slice/user-%d.slice/user@%d.service/%s", uid, uid, EngineSlice)
}

// WorkloadCgroups are the metadata-blocked workload cgroups on a node whose
// daemon runs as uid: DefaultWorkloadCgroups and the engines' user slice.
func WorkloadCgroups(uid int) []string {
	out := append([]string(nil), DefaultWorkloadCgroups...)
	return append(out, UserEngineCgroup(uid))
}

// SelectWorkloadCgroups returns the candidates that exist (exists reports it
// for a path normalized below the cgroup root). On a node with a cloud account
// it refuses an empty result: the output-hook block would match nothing.
func SelectWorkloadCgroups(candidates []string, exists func(rel string) bool) ([]string, []string, error) {
	var found, missing []string
	for _, c := range candidates {
		rel, err := NormalizeCgroupPath(c)
		if err != nil {
			return nil, nil, err
		}
		if exists(rel) {
			found = append(found, rel)
		} else {
			missing = append(missing, rel)
		}
	}
	if len(found) == 0 {
		return nil, missing, fmt.Errorf("no metadata-blocked workload cgroup exists (wanted %s): %w", strings.Join(missing, ", "), ErrValidation)
	}
	return found, missing, nil
}

// ErrWorkloadOutsideMatchedCgroup is returned when a workload on a node with a
// cloud account would run outside every metadata-blocked workload cgroup.
var ErrWorkloadOutsideMatchedCgroup = errors.New("workload cgroup is outside the metadata-blocked workload cgroups on a node with a cloud account")

// NormalizeCgroupPath returns p as a clean path relative to the cgroup v2 root.
// A bare systemd slice name ("a-b.slice") expands to its nested path
// ("a.slice/a-b.slice"). The root itself, ".." and empty paths are invalid.
func NormalizeCgroupPath(p string) (string, error) {
	raw := strings.TrimSpace(p)
	s := strings.TrimPrefix(raw, "/sys/fs/cgroup")
	s = strings.Trim(s, "/")
	if s != "" && !strings.Contains(s, "/") && strings.HasSuffix(s, ".slice") {
		s = expandSliceName(s)
	}
	s = path.Clean(s)
	if s == "." || s == "" || s == ".." || strings.HasPrefix(s, "../") || strings.Contains(s, "/../") {
		return "", fmt.Errorf("invalid cgroup path %q: %w", raw, ErrValidation)
	}
	return s, nil
}

// expandSliceName expands a systemd slice name to its path below the root.
func expandSliceName(name string) string {
	base := strings.TrimSuffix(name, ".slice")
	if base == "" || base == "-" {
		return name
	}
	parts := strings.Split(base, "-")
	out := make([]string, 0, len(parts))
	for i := range parts {
		out = append(out, strings.Join(parts[:i+1], "-")+".slice")
	}
	return strings.Join(out, "/")
}

// CgroupPathUnder reports whether normalized child equals or is below parent.
func CgroupPathUnder(child, parent string) bool {
	return child == parent || strings.HasPrefix(child, parent+"/")
}

// CheckWorkloadCgroupAllowed refuses, on a node with a cloud account, a workload
// (kind and name name it in the error) whose cgroup parent is not under one of
// DefaultWorkloadCgroups, since the output-hook metadata block would not match it.
func CheckWorkloadCgroupAllowed(cloudNode bool, cgroupParent string, kind, name string) error {
	return CheckWorkloadCgroupAllowedIn(cloudNode, cgroupParent, DefaultWorkloadCgroups, kind, name)
}

// CheckWorkloadCgroupAllowedIn is CheckWorkloadCgroupAllowed against matched.
func CheckWorkloadCgroupAllowedIn(cloudNode bool, cgroupParent string, matched []string, kind, name string) error {
	if !cloudNode {
		return nil
	}
	p, err := NormalizeCgroupPath(cgroupParent)
	if err != nil {
		return fmt.Errorf("%s %q has cgroup parent %q: %w: %w", kind, name, cgroupParent, ErrWorkloadOutsideMatchedCgroup, ErrValidation)
	}
	for _, m := range matched {
		mp, err := NormalizeCgroupPath(m)
		if err != nil {
			continue
		}
		if CgroupPathUnder(p, mp) {
			return nil
		}
	}
	return fmt.Errorf("%s %q has cgroup parent %q: %w: %w", kind, name, cgroupParent, ErrWorkloadOutsideMatchedCgroup, ErrValidation)
}
