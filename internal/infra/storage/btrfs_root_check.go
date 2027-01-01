// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/moby/sys/mountinfo"

	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// systemSnapshotsDir is the directory system snapshot tools keep their
// snapshots in, at the root of the filesystem they cover.
const systemSnapshotsDir = ".snapshots"

// BtrfsSharedRootWarning says that drive quotas are on for a Btrfs filesystem
// that also holds the root filesystem or system snapshots.
type BtrfsSharedRootWarning struct {
	DrivesDir string
	FSID      string
	// SharedRoot: the drives directory is on the same Btrfs filesystem as /.
	SharedRoot bool
	// HasSnapshots: that filesystem has a .snapshots directory.
	HasSnapshots bool
}

// Message explains the problem and the fix. It is shown in the node status, so
// it names no host path.
func (w *BtrfsSharedRootWarning) Message() string {
	var with string
	switch {
	case w.SharedRoot && w.HasSnapshots:
		with = "the root filesystem (/) and system snapshots (" + systemSnapshotsDir + ")"
	case w.SharedRoot:
		with = "the root filesystem (/)"
	default:
		with = "system snapshots (" + systemSnapshotsDir + ")"
	}
	return fmt.Sprintf("drives-dir has Btrfs quotas enabled and shares its filesystem with %s: "+
		"deleting snapshots there can stall all writes to the filesystem for a long time. "+
		"Put drives-dir on a dedicated Btrfs filesystem.", with)
}

// btrfsRootProbe is what the check reads from the host.
type btrfsRootProbe struct {
	isBtrfs      func(path string) (bool, error)
	getFSID      func(path string) (string, error)
	mountRootFor func(path string) (string, error)
	hasDir       func(path string) bool
}

// CheckBtrfsSharedRoot returns a warning when drive quotas are enabled and
// drivesDir is on a Btrfs filesystem shared with / or with system snapshots,
// else nil. It is best effort: what can't be read doesn't warn.
func CheckBtrfsSharedRoot(drivesDir string, quotaEnabled bool) *BtrfsSharedRootWarning {
	return checkBtrfsSharedRoot(drivesDir, quotaEnabled, btrfsRootProbe{
		isBtrfs:      btrfs.IsBtrfs,
		getFSID:      btrfs.GetFSID,
		mountRootFor: mountRootFor,
		hasDir:       isDir,
	})
}

func checkBtrfsSharedRoot(drivesDir string, quotaEnabled bool, p btrfsRootProbe) *BtrfsSharedRootWarning {
	if !quotaEnabled {
		return nil
	}
	dir := drivesDir
	ok, err := p.isBtrfs(dir)
	if errors.Is(err, fs.ErrNotExist) {
		// not created yet: it will be on its parent's filesystem
		dir = filepath.Dir(drivesDir)
		ok, err = p.isBtrfs(dir)
	}
	if err != nil || !ok {
		return nil
	}

	w := &BtrfsSharedRootWarning{DrivesDir: drivesDir}
	if id, err := p.getFSID(dir); err == nil {
		w.FSID = id
	}
	if rootBtrfs, err := p.isBtrfs("/"); err == nil && rootBtrfs && w.FSID != "" {
		// The filesystem ID, unlike the device number, is the same for every
		// subvolume, also when they are mounted separately.
		rootID, err := p.getFSID("/")
		w.SharedRoot = err == nil && rootID == w.FSID
	}
	if w.SharedRoot {
		w.HasSnapshots = p.hasDir(filepath.Join("/", systemSnapshotsDir))
	}
	if !w.HasSnapshots {
		if root, err := p.mountRootFor(dir); err == nil {
			w.HasSnapshots = p.hasDir(filepath.Join(root, systemSnapshotsDir))
		}
	}
	if !w.SharedRoot && !w.HasSnapshots {
		return nil
	}
	return w
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// mountRootFor returns the mountpoint of the filesystem path is on.
func mountRootFor(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return "", err
	}
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return "", fmt.Errorf("read mounts: %w", err)
	}
	root := longestMountpoint(abs, mounts)
	if root == "" {
		return "", fmt.Errorf("no mount found for %s", abs)
	}
	return root, nil
}

// longestMountpoint returns the deepest mountpoint that is path or one of its
// parents ("" without one).
func longestMountpoint(path string, mounts []*mountinfo.Info) string {
	best := ""
	for _, m := range mounts {
		mp := m.Mountpoint
		if (path == mp || strings.HasPrefix(path, strings.TrimSuffix(mp, "/")+"/")) && len(mp) > len(best) {
			best = mp
		}
	}
	return best
}
