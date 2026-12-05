// Package ramdisk tells whether a directory is on a RAM disk (tmpfs), where build workspaces
// live: their files are memory, counted against what the machine has.
package ramdisk

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// tmpfsMagic is TMPFS_MAGIC of statfs(2).
const tmpfsMagic = 0x01021994

// IsTmpfs reports whether dir, or the nearest directory above it that exists, is on a tmpfs.
func IsTmpfs(dir string) (bool, error) {
	if !filepath.IsAbs(dir) {
		return false, errors.New("not an absolute path")
	}
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		var st syscall.Statfs_t
		err := syscall.Statfs(d, &st)
		if err == nil {
			return int64(st.Type) == tmpfsMagic, nil
		}
		if !errors.Is(err, os.ErrNotExist) || d == "/" {
			return false, err
		}
	}
}
