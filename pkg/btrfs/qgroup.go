// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Qgroups above level 0 group subvolumes together: a level-1 qgroup holding
// a subvolume and its snapshots counts the bytes they share only once, and
// its exclusive limit bounds all of them together.

// ErrInvalidQgroupID is returned for a qgroup ID that is malformed or names
// the wrong level.
var ErrInvalidQgroupID = errors.New("btrfs: invalid qgroup id")

// QgroupID builds a qgroup ID from its level and its ID within the level.
func QgroupID(level uint16, id uint64) uint64 {
	return uint64(level)<<qgroupLevelShift | id&(1<<qgroupLevelShift-1)
}

// FormatQgroupID renders a qgroup ID as btrfs-progs does: "<level>/<id>".
func FormatQgroupID(q uint64) string {
	return fmt.Sprintf("%d/%d", q>>qgroupLevelShift, q&(1<<qgroupLevelShift-1))
}

// ParseQgroupID parses "<level>/<id>".
func ParseQgroupID(s string) (uint64, error) {
	l, i, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return 0, fmt.Errorf("%w: %q (want <level>/<id>)", ErrInvalidQgroupID, s)
	}
	level, err := strconv.ParseUint(l, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: level: %v", ErrInvalidQgroupID, s, err)
	}
	id, err := strconv.ParseUint(i, 10, 64)
	if err != nil || id >= 1<<qgroupLevelShift {
		return 0, fmt.Errorf("%w: %q: id out of range", ErrInvalidQgroupID, s)
	}
	return QgroupID(uint16(level), id), nil
}

// ParseGroupQgroupID parses a qgroup ID above level 0, as the groups made by
// CreateQgroup must be: level-0 qgroups belong to subvolumes.
func ParseGroupQgroupID(s string) (uint64, error) {
	q, err := ParseQgroupID(s)
	if err != nil {
		return 0, err
	}
	if q>>qgroupLevelShift == 0 || q&(1<<qgroupLevelShift-1) == 0 {
		return 0, fmt.Errorf("%w: %q: want a level above 0 and a non-zero id", ErrInvalidQgroupID, s)
	}
	return q, nil
}

// SubvolumeID returns the ID of the subvolume whose root is path.
func SubvolumeID(path string) (uint64, error) { return getSubvolumeID(path) }

// CreateQgroup creates the qgroup q in the filesystem holding fsPath. An
// existing qgroup is no error. Requires CAP_SYS_ADMIN.
func CreateQgroup(fsPath string, q uint64) error {
	args := ioctlQgroupCreateArgs{Create: 1, Qgroupid: q}
	if _, err := ioctlPath(fsPath, iocQgroupCreate, unsafe.Pointer(&args)); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return fmt.Errorf("btrfs: create qgroup %s: %w", FormatQgroupID(q), err)
	}
	return nil
}

// AssignQgroup makes qgroup src a member of qgroup dst. It reports whether
// the kernel marked the qgroup numbers inconsistent, which a rescan fixes:
// that happens when src shares data that dst can't account for quickly, for
// example an existing subvolume. A relation that already exists is no error
// and needs no rescan. Requires CAP_SYS_ADMIN.
func AssignQgroup(fsPath string, src, dst uint64) (needRescan bool, err error) {
	args := ioctlQgroupAssignArgs{Assign: 1, Src: src, Dst: dst}
	r, err := ioctlPath(fsPath, iocQgroupAssign, unsafe.Pointer(&args))
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return false, nil
		}
		return false, fmt.Errorf("btrfs: assign qgroup %s to %s: %w", FormatQgroupID(src), FormatQgroupID(dst), err)
	}
	return r > 0, nil
}

// RescanQuotaWait rescans the qgroup numbers of the filesystem holding
// fsPath and waits for the rescan to finish. A rescan already running is
// waited for. Requires CAP_SYS_ADMIN.
func RescanQuotaWait(fsPath string) error {
	var args ioctlQuotaRescanArgs
	if _, err := ioctlPath(fsPath, iocQuotaRescan, unsafe.Pointer(&args)); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		return fmt.Errorf("btrfs: quota rescan %s: %w", fsPath, err)
	}
	if _, err := ioctlPath(fsPath, iocQuotaRescanWait, nil); err != nil {
		return fmt.Errorf("btrfs: wait for quota rescan %s: %w", fsPath, err)
	}
	return nil
}

// SetQgroupExclusiveLimit limits the exclusive bytes of qgroup q, in the
// filesystem holding fsPath, to maxBytes (0 clears the limit). Once it is
// reached, writes that would grow the qgroup fail with EDQUOT. Requires
// CAP_SYS_ADMIN.
func SetQgroupExclusiveLimit(fsPath string, q, maxBytes uint64) error {
	var args ioctlQgroupLimitArgs
	args.Qgroupid = q
	args.Lim.Flags = qgroupLimitMaxExcl
	args.Lim.MaxExcl = maxBytes
	if maxBytes == 0 {
		args.Lim.MaxExcl = ^uint64(0)
	}
	if _, err := ioctlPath(fsPath, iocQgroupLimit, unsafe.Pointer(&args)); err != nil {
		return fmt.Errorf("btrfs: limit qgroup %s: %w", FormatQgroupID(q), err)
	}
	return nil
}

// GetQgroupUsage returns the usage and limits of qgroup q in the filesystem
// holding path, read from sysfs without capabilities. It returns
// ErrQuotaNotEnabled when quotas are off or the qgroup doesn't exist.
func GetQgroupUsage(path string, q uint64) (QuotaUsage, error) {
	fsid, err := GetFSID(path)
	if err != nil {
		return QuotaUsage{}, err
	}
	return readQgroupDir(filepath.Join(sysfsBase, fsid, "qgroups", qgroupSysfsName(q)))
}

// QgroupExists reports whether qgroup q exists in the filesystem holding
// path. It is false when quotas are off.
func QgroupExists(path string, q uint64) (bool, error) {
	fsid, err := GetFSID(path)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(filepath.Join(sysfsBase, fsid, "qgroups", qgroupSysfsName(q)))
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("btrfs: stat qgroup %s: %w", FormatQgroupID(q), err)
}

// qgroupSysfsName is the name of qgroup q's directory in sysfs.
func qgroupSysfsName(q uint64) string {
	return fmt.Sprintf("%d_%d", q>>qgroupLevelShift, q&(1<<qgroupLevelShift-1))
}

// readQgroupDir reads one qgroup's numbers from its sysfs directory.
func readQgroupDir(dir string) (QuotaUsage, error) {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return QuotaUsage{}, ErrQuotaNotEnabled
		}
		return QuotaUsage{}, fmt.Errorf("btrfs: stat qgroup dir: %w", err)
	}
	var u QuotaUsage
	for _, f := range []struct {
		name string
		dst  *uint64
	}{
		{"referenced", &u.Referenced},
		{"exclusive", &u.Exclusive},
		{"max_referenced", &u.MaxReferenced},
		{"max_exclusive", &u.MaxExclusive},
	} {
		v, err := readSysfsUint64(filepath.Join(dir, f.name))
		if err != nil {
			return QuotaUsage{}, fmt.Errorf("btrfs: read %s: %w", f.name, err)
		}
		*f.dst = v
	}
	return u, nil
}

// CreateSnapshotInherit is CreateSnapshot, with the new snapshot made a
// member of the qgroups in inherit as it is created (btrfs subvolume
// snapshot -i). Joining at creation needs no rescan.
func CreateSnapshotInherit(source, dest string, readOnly bool, inherit []uint64) error {
	if len(inherit) == 0 {
		return CreateSnapshot(source, dest, readOnly)
	}
	parent := filepath.Dir(dest)
	name := filepath.Base(dest)
	if len(name) > subvolNameMax {
		return fmt.Errorf("btrfs: snapshot dest %s: %w", dest, ErrNameTooLong)
	}
	ok, err := IsSubvolume(source)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot: %w", err)
	}
	if !ok {
		return fmt.Errorf("btrfs: snapshot source %s: %w", source, ErrNotSubvolume)
	}
	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("btrfs: snapshot dest %s: %w", dest, ErrExists)
	}

	// struct btrfs_qgroup_inherit followed by its qgroup IDs.
	buf := make([]uint64, qgroupInheritWords+len(inherit))
	buf[1] = uint64(len(inherit)) // num_qgroups
	copy(buf[qgroupInheritWords:], inherit)

	srcFd, err := unix.Open(source, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open source %s: %w", source, err)
	}
	defer unix.Close(srcFd)
	dstFd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("btrfs: open dest parent %s: %w", parent, err)
	}
	defer unix.Close(dstFd)

	var args ioctlVolArgsV2
	args.Fd = int64(srcFd)
	args.Flags = subvolQgroupInherit
	if readOnly {
		args.Flags |= subvolRdonly
	}
	args.Unused[0] = uint64(len(buf) * 8)                     // size
	args.Unused[1] = uint64(uintptr(unsafe.Pointer(&buf[0]))) // qgroup_inherit
	copy(args.Name[:], name)
	err = ioctl(uintptr(dstFd), iocSnapCreateV2, uintptr(unsafe.Pointer(&args)))
	runtime.KeepAlive(buf)
	if err != nil {
		return fmt.Errorf("btrfs: snapshot %s -> %s (qgroup inherit): %w", source, dest, err)
	}
	return nil
}

// ioctlPath runs an ioctl on the directory path and returns its result.
func ioctlPath(path string, req uintptr, arg unsafe.Pointer) (uintptr, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("btrfs: open %s: %w", path, err)
	}
	defer unix.Close(fd)
	r, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if errno != 0 {
		return 0, errno
	}
	return r, nil
}

// QuotaInconsistent reports whether the kernel marked the qgroup numbers of
// the filesystem holding path inconsistent (sysfs qgroups/inconsistent): until
// a quota rescan finishes, qgroup readings can't be trusted (a subvolume may
// read 0 bytes). Read from sysfs without capabilities. It returns
// ErrQuotaNotEnabled when quotas are off; a kernel without the inconsistent
// file reports consistent numbers.
func QuotaInconsistent(path string) (bool, error) {
	fsid, err := GetFSID(path)
	if err != nil {
		return false, err
	}
	return quotaInconsistentDir(filepath.Join(sysfsBase, fsid, "qgroups"))
}

// quotaInconsistentDir reads the inconsistent flag from a sysfs qgroups
// directory.
func quotaInconsistentDir(dir string) (bool, error) {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return false, ErrQuotaNotEnabled
		}
		return false, fmt.Errorf("btrfs: stat qgroups dir: %w", err)
	}
	v, err := readSysfsUint64(filepath.Join(dir, "inconsistent"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil // an older kernel without the flag
		}
		return false, fmt.Errorf("btrfs: read qgroups inconsistent: %w", err)
	}
	return v != 0, nil
}

// ErrQgroupsUnverified is returned by RequireQgroupsConsistent when the
// kernel gives no positive evidence that the qgroup numbers are consistent.
var ErrQgroupsUnverified = errors.New("btrfs: qgroup consistency not verified")

// RequireQgroupsConsistent returns nil only when the kernel explicitly
// reports the qgroup numbers of the filesystem holding path consistent: the
// sysfs file qgroups/inconsistent reads exactly "0". Unlike
// QuotaInconsistent, a missing file (an older kernel) is not taken as
// consistent: it fails with ErrQgroupsUnverified, as does any other value.
// Quotas off fail with ErrQuotaNotEnabled. Read from sysfs without
// capabilities.
func RequireQgroupsConsistent(path string) error {
	fsid, err := GetFSID(path)
	if err != nil {
		return err
	}
	return requireQgroupsConsistentDir(filepath.Join(sysfsBase, fsid, "qgroups"))
}

// requireQgroupsConsistentDir is RequireQgroupsConsistent on a sysfs
// qgroups directory.
func requireQgroupsConsistentDir(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return ErrQuotaNotEnabled
		}
		return fmt.Errorf("btrfs: stat qgroups dir: %w", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "inconsistent"))
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: no qgroups/inconsistent flag", ErrQgroupsUnverified)
		}
		return fmt.Errorf("%w: read qgroups/inconsistent: %w", ErrQgroupsUnverified, err)
	}
	if v := strings.TrimSpace(string(data)); v != "0" {
		return fmt.Errorf("%w: qgroups/inconsistent = %q", ErrQgroupsUnverified, v)
	}
	return nil
}
