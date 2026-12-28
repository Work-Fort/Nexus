// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveHostPath returns p made absolute and clean, with symlinks resolved on
// its deepest existing ancestor and the remaining (not yet existing) suffix
// appended unchanged.
func ResolveHostPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("empty path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	existing, rest := abs, ""
	for {
		resolved, err := filepath.EvalSymlinks(existing)
		if err == nil {
			if rest == "" {
				return resolved, nil
			}
			return filepath.Join(resolved, rest), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
}

// pathWithin reports whether p equals base or lies under it. Both are clean
// absolute paths.
func pathWithin(p, base string) bool {
	if p == base {
		return true
	}
	if base == string(filepath.Separator) {
		return true
	}
	return strings.HasPrefix(p, base+string(filepath.Separator))
}

// CheckDeniedHostPath refuses a host path candidate that, after symlink
// resolution of both sides, equals, lies under, or is an ancestor of any entry
// in denied (the bootstrap denied_host_paths). An ancestor is refused because
// mounting it would expose the denied folder through the mount.
func CheckDeniedHostPath(candidate string, denied []string) error {
	if len(denied) == 0 {
		return nil
	}
	c, err := ResolveHostPath(candidate)
	if err != nil {
		return fmt.Errorf("host path %q: %w", candidate, err)
	}
	for _, d := range denied {
		if strings.TrimSpace(d) == "" {
			continue
		}
		rd, err := ResolveHostPath(d)
		if err != nil {
			return fmt.Errorf("denied_host_paths entry %q: %w", d, err)
		}
		if pathWithin(c, rd) {
			return fmt.Errorf("host path %q is inside denied_host_paths entry %q: %w", candidate, d, ErrValidation)
		}
		if pathWithin(rd, c) {
			return fmt.Errorf("host path %q is an ancestor of denied_host_paths entry %q and would expose it: %w", candidate, d, ErrValidation)
		}
	}
	return nil
}

// ValidateDeniedHostPaths checks that every denied_host_paths entry is an
// absolute path.
func ValidateDeniedHostPaths(denied []string) error {
	for _, d := range denied {
		if !filepath.IsAbs(strings.TrimSpace(d)) {
			return fmt.Errorf("denied_host_paths entry %q must be an absolute path: %w", d, ErrValidation)
		}
	}
	return nil
}
