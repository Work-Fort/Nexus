// SPDX-License-Identifier: Apache-2.0

package caps

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// SafePath is the PATH privileged helpers use for themselves and the programs they
// run, so a caller can't put its own binary ahead of a system one.
const SafePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// TrustedExecutable resolves path's symlinks and checks that the file and every
// directory above it are owned by root and not writable by group or others, so no
// unprivileged user could have placed or swapped the program a helper is about to
// run with raised capabilities. It returns the resolved path.
func TrustedExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s: not an absolute path", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", resolved)
	}
	for p := resolved; ; p = filepath.Dir(p) {
		if err := rootOwnedNotWritable(p); err != nil {
			return "", err
		}
		if p == filepath.Dir(p) {
			return resolved, nil
		}
	}
}

func rootOwnedNotWritable(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("stat: unsupported platform")
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s: not owned by root", p)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by group or others", p)
	}
	return nil
}

// FindTrusted returns the first of names (absolute paths) that exists and passes
// TrustedExecutable.
func FindTrusted(names ...string) (string, error) {
	var errs []error
	for _, n := range names {
		p, err := TrustedExecutable(n)
		if err == nil {
			return p, nil
		}
		errs = append(errs, err)
	}
	return "", errors.Join(errs...)
}
