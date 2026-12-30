// SPDX-License-Identifier: Apache-2.0

// Package storage implements domain.Storage for persistent data volumes.
package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// BtrfsStorage implements domain.Storage using btrfs subvolumes, and
// domain.DriveSnapshotSpace with the quota helper.
type BtrfsStorage struct {
	basePath    string
	quotaHelper string // path to nexus-quota binary; empty = no enforcement
	btrfsHelper string // path to nexus-btrfs binary; empty = direct btrfs calls
}

// NewBtrfs creates a BtrfsStorage without quota enforcement.
func NewBtrfs(basePath string) (*BtrfsStorage, error) {
	return NewBtrfsWithOpts(basePath, "", "")
}

// NewBtrfsWithQuota creates a BtrfsStorage with optional quota enforcement.
// If quotaHelper is non-empty, it is called to set quota limits.
func NewBtrfsWithQuota(basePath, quotaHelper string) (*BtrfsStorage, error) {
	return NewBtrfsWithOpts(basePath, quotaHelper, "")
}

// NewBtrfsWithOpts creates a BtrfsStorage with optional helpers.
func NewBtrfsWithOpts(basePath, quotaHelper, btrfsHelper string) (*BtrfsStorage, error) {
	if err := os.MkdirAll(basePath, 0755); err != nil {
		return nil, fmt.Errorf("create drives dir %s: %w", basePath, err)
	}
	ok, err := btrfs.IsBtrfs(basePath)
	if err != nil {
		return nil, fmt.Errorf("check btrfs %s: %w", basePath, err)
	}
	if !ok {
		return nil, fmt.Errorf("drives dir %s is not on a btrfs filesystem", basePath)
	}
	return &BtrfsStorage{basePath: basePath, quotaHelper: quotaHelper, btrfsHelper: btrfsHelper}, nil
}

func (s *BtrfsStorage) CreateVolume(ctx context.Context, name string, sizeBytes uint64) (string, error) {
	path := filepath.Join(s.basePath, name)
	if err := btrfs.CreateSubvolume(path); err != nil {
		return "", fmt.Errorf("create volume %s: %w", name, err)
	}

	if err := s.SetVolumeQuota(ctx, name, sizeBytes); err != nil {
		s.removeSubvolume(context.WithoutCancel(ctx), path) //nolint:errcheck // rollback best-effort
		return "", err
	}

	return path, nil
}

// SetVolumeQuota limits the named volume through the quota helper.
func (s *BtrfsStorage) SetVolumeQuota(ctx context.Context, name string, sizeBytes uint64) error {
	if s.quotaHelper == "" || sizeBytes == 0 {
		return nil
	}
	out, err := exec.CommandContext(ctx, s.quotaHelper, "set-limit", filepath.Join(s.basePath, name),
		strconv.FormatUint(sizeBytes, 10)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("set quota on %s: %w: %s", name, err, out)
	}
	return nil
}

// DeleteVolume removes the named volume. Its quota limit is lifted first: a
// volume at its limit can't even unlink files, so removing it file by file
// (the unprivileged path) would fail with "Disk quota exceeded". When the
// removal fails, the volume keeps existing, so its limit is put back. A
// volume that is already gone counts as deleted.
func (s *BtrfsStorage) DeleteVolume(ctx context.Context, name string) error {
	path := filepath.Join(s.basePath, name)
	limit := s.clearVolumeQuota(ctx, name)
	if err := s.removeSubvolume(ctx, path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if limit > 0 {
			if rerr := s.SetVolumeQuota(ctx, name, limit); rerr != nil {
				log.Error("delete volume: restore quota limit", "volume", name, "limit", limit, "err", rerr)
			}
		}
		return fmt.Errorf("delete volume %s: %w", name, err)
	}
	return nil
}

// deleteSubvolume removes a subvolume, falling back to removing it file by
// file; replaceable in tests.
var deleteSubvolume = btrfs.DeleteSubvolume

// createSnapshot snapshots a subvolume; replaceable in tests.
var createSnapshot = btrfs.CreateSnapshot

// destroySubvolume destroys a subvolume as the daemon, whole or not at all;
// replaceable in tests.
var destroySubvolume = btrfs.DestroySubvolume

// removeSubvolume removes the subvolume at path. Without the btrfs helper it
// is btrfs.DeleteSubvolume. With the helper, the daemon first asks the kernel
// to destroy the subvolume itself; when the kernel refuses for lack of
// privilege (EPERM: the filesystem is not mounted with user_subvol_rm_allowed;
// EACCES: the subvolume root is not the daemon's to write), the helper
// destroys it with CAP_SYS_ADMIN. It never removes files one by one then, so
// a failure leaves the subvolume whole, even when it holds files of other
// users such as a guest's database. A plain directory (not a subvolume) is
// removed as before. A missing path fails with fs.ErrNotExist.
func (s *BtrfsStorage) removeSubvolume(ctx context.Context, path string) error {
	return removeSubvolumeWith(ctx, s.btrfsHelper, path)
}

func removeSubvolumeWith(ctx context.Context, helper, path string) error {
	if helper == "" {
		return deleteSubvolume(path)
	}
	err := destroySubvolume(path)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, btrfs.ErrNotSubvolume):
		return deleteSubvolume(path)
	case !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES):
		return err
	}
	out, herr := exec.CommandContext(ctx, helper, "delete", path).CombinedOutput()
	if herr == nil {
		return nil
	}
	if _, lerr := os.Lstat(path); errors.Is(lerr, fs.ErrNotExist) {
		return nil // removed meanwhile
	}
	return fmt.Errorf("%w; nexus-btrfs delete: %w: %s", err, herr, bytes.TrimSpace(out))
}

// quotaUsage reads a subvolume's usage and limits; replaceable in tests.
var quotaUsage = btrfs.GetQuotaUsage

// clearVolumeQuota lifts the quota limit of the named volume through the
// quota helper, if there is one and the volume exists. It returns the limit
// it found before, or 0 when there was none or it could not be read. A failure
// is logged and otherwise ignored: the volume may have no limit, or quotas may
// be off.
func (s *BtrfsStorage) clearVolumeQuota(ctx context.Context, name string) uint64 {
	if s.quotaHelper == "" {
		return 0
	}
	path := filepath.Join(s.basePath, name)
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		return 0
	}
	var limit uint64
	if u, err := quotaUsage(path); err == nil && u.MaxReferenced != math.MaxUint64 {
		limit = u.MaxReferenced
	}
	out, err := exec.CommandContext(ctx, s.quotaHelper, "clear-limit", path).CombinedOutput()
	if err != nil {
		log.Warn("delete volume: lift quota limit", "volume", name, "err", err,
			"output", strings.TrimSpace(string(out)))
		return 0
	}
	return limit
}

func (s *BtrfsStorage) VolumePath(name string) string {
	return filepath.Join(s.basePath, name)
}

// SendVolume creates a read-only snapshot of the named volume and writes a
// btrfs send stream to w. The temporary snapshot is cleaned up after sending.
func (s *BtrfsStorage) SendVolume(ctx context.Context, name string, w io.Writer) error {
	srcPath := filepath.Join(s.basePath, name)
	snapPath := srcPath + ".export-snap"

	// A volume in a snapshot group exports through a snapshot that joins
	// the same group, so the export never leaves qgroups inconsistent.
	group, inGroup, err := s.snapshotGroupMembership(ctx, srcPath, 0)
	if err != nil {
		return fmt.Errorf("create export snapshot %s: %w", name, err)
	}
	if err := s.snapshotInGroup(ctx, srcPath, snapPath, true, group, inGroup); err != nil {
		return fmt.Errorf("create export snapshot %s: %w", name, err)
	}
	defer s.removeSubvolume(context.WithoutCancel(ctx), snapPath) //nolint:errcheck // best-effort cleanup

	return s.sendStream(ctx, snapPath, w)
}

// ReceiveVolume reads a btrfs send stream from r and receives it as a new
// volume named name. The stream must be a full send of one subvolume named
// name+".export-snap" (see btrfs.StreamReader); with maxBytes > 0 it may not
// materialise more than maxBytes. It is received into a private staging
// directory under basePath, checked, and only then moved to the volume path,
// so a failed or rejected receive leaves nothing behind. A rejected stream or
// an oversized result fails with domain.ErrValidation.
func (s *BtrfsStorage) ReceiveVolume(ctx context.Context, name string, r io.Reader, maxBytes uint64) (err error) {
	targetPath := filepath.Join(s.basePath, name)
	if _, err := os.Lstat(targetPath); err == nil {
		return fmt.Errorf("receive volume %s: %w", name, os.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("receive volume %s: %w", name, err)
	}

	staging, err := os.MkdirTemp(s.basePath, ".receive-*")
	if err != nil {
		return fmt.Errorf("receive volume %s: staging dir: %w", name, err)
	}
	defer func() {
		if err != nil {
			s.discardStaging(context.WithoutCancel(ctx), staging)
			return
		}
		os.Remove(staging) //nolint:errcheck // empty after the rename
	}()

	// btrfs receive creates the subvolume with the original snapshot name.
	snapName := name + ".export-snap"
	stream := btrfs.NewBoundedStreamReader(r, snapName, maxBytes)
	recvErr := s.receiveStream(ctx, staging, stream)
	if verr := stream.Err(); verr != nil {
		return fmt.Errorf("receive volume %s: %w: %w", name, verr, domain.ErrValidation)
	}
	if recvErr != nil {
		return fmt.Errorf("receive volume %s: %w", name, recvErr)
	}

	receivedPath := filepath.Join(staging, snapName)
	if fi, err := os.Lstat(receivedPath); err != nil || !fi.IsDir() {
		return fmt.Errorf("receive volume %s: no subvolume %s received: %w", name, snapName, domain.ErrValidation)
	}
	if maxBytes > 0 {
		if err := checkUsage(receivedPath, maxBytes); err != nil {
			return fmt.Errorf("receive volume %s: %w", name, err)
		}
	}

	// Make it writable while still staged, so the volume path never shows a
	// read-only subvolume and a failure here is rolled back with the staging
	// directory.
	if err := s.setReadOnly(ctx, receivedPath, false); err != nil {
		return fmt.Errorf("receive volume %s: %w", name, err)
	}
	if err := os.Rename(receivedPath, targetPath); err != nil {
		return fmt.Errorf("rename received volume: %w", err)
	}
	return nil
}

// checkUsage fails with domain.ErrValidation if the subvolume at path uses
// more than maxBytes, by its qgroup (when quotas are on) or by the blocks its
// files allocate (qgroups may be off or not yet updated).
func checkUsage(path string, maxBytes uint64) error {
	used, err := subvolumeUsage(path, maxBytes)
	if err != nil {
		return fmt.Errorf("check received usage: %w", err)
	}
	if used > maxBytes {
		return fmt.Errorf("received %d bytes, over the %d byte limit: %w", used, maxBytes, domain.ErrValidation)
	}
	return nil
}

// subvolumeUsage returns the larger of the subvolume's qgroup referenced
// bytes (when quotas are on) and the blocks its files allocate. With
// stopAbove > 0 it may stop counting, and return early, once the usage is
// over stopAbove.
func subvolumeUsage(path string, stopAbove uint64) (uint64, error) {
	var qgroup uint64
	if u, err := btrfs.GetQuotaUsage(path); err == nil {
		qgroup = u.Referenced
		if stopAbove > 0 && qgroup > stopAbove {
			return qgroup, nil
		}
	}
	errOver := errors.New("over")
	type inode struct{ dev, ino uint64 }
	seen := make(map[inode]struct{})
	var used uint64
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Blocks > 0 {
			// Count a hard-linked file's blocks once, not per name.
			if st.Nlink > 1 {
				k := inode{uint64(st.Dev), st.Ino} //nolint:unconvert // Dev's type varies by arch
				if _, dup := seen[k]; dup {
					return nil
				}
				seen[k] = struct{}{}
			}
			used += uint64(st.Blocks) * 512
		}
		if stopAbove > 0 && used > stopAbove {
			return errOver
		}
		return nil
	})
	if err != nil && !errors.Is(err, errOver) {
		return 0, err
	}
	return max(used, qgroup), nil
}

// VolumeUsage returns how many bytes the named volume uses, measured the way
// ReceiveVolume checks its maxBytes limit.
func (s *BtrfsStorage) VolumeUsage(_ context.Context, name string) (uint64, error) {
	used, err := subvolumeUsage(filepath.Join(s.basePath, name), 0)
	if err != nil {
		return 0, fmt.Errorf("usage of volume %s: %w", name, err)
	}
	return used, nil
}

// MeasureVolumeUsage returns how many bytes the named volume references, for
// read-only storage reporting. With btrfs quotas on it reads the qgroup's
// referenced bytes from sysfs and does not walk the volume, so directories
// the daemon cannot read (a service's 0700 data directory) don't matter. Only
// when quotas are off does it count the files' blocks; a directory it cannot
// read there is an error, never a smaller count.
func (s *BtrfsStorage) MeasureVolumeUsage(_ context.Context, name string) (uint64, error) {
	path := filepath.Join(s.basePath, name)
	u, err := quotaUsage(path)
	if err == nil {
		return u.Referenced, nil
	}
	if !errors.Is(err, btrfs.ErrQuotaNotEnabled) {
		return 0, fmt.Errorf("usage of volume %s: %w", name, err)
	}
	used, err := subvolumeUsage(path, 0)
	if err != nil {
		return 0, fmt.Errorf("usage of volume %s: %w", name, err)
	}
	return used, nil
}

// quotaInconsistent reports whether a filesystem's qgroup numbers are marked
// inconsistent; replaceable in tests.
var quotaInconsistent = btrfs.QuotaInconsistent

// QuotaInconsistent reports whether the kernel marked the drives filesystem's
// qgroup numbers inconsistent (a quota rescan is needed before they can be
// trusted). When quotas are off the error matches domain.ErrQuotaNotEnabled
// (and btrfs.ErrQuotaNotEnabled).
func (s *BtrfsStorage) QuotaInconsistent(_ context.Context) (bool, error) {
	bad, err := quotaInconsistent(s.basePath)
	if errors.Is(err, btrfs.ErrQuotaNotEnabled) {
		return false, fmt.Errorf("%w: %w", domain.ErrQuotaNotEnabled, err)
	}
	return bad, err
}

// SyncVolumes commits the drives filesystem (syncfs), so that volumes just
// received, renamed or deleted survive a power cut.
func (s *BtrfsStorage) SyncVolumes(context.Context) error {
	return syncFS(s.basePath)
}

// syncFS flushes the whole filesystem holding path.
func syncFS(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("sync filesystem of %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return fmt.Errorf("sync filesystem of %s: %w", path, err)
	}
	return nil
}

// QuarantinePrefix starts the names QuarantineVolume moves volumes to.
const QuarantinePrefix = ".quarantine-"

// QuarantineVolume moves the volume aside, out of use but intact, to
// "<drives dir>/.quarantine-<name>-<UTC timestamp>", syncs the filesystem and
// returns the new path. Recovery uses it instead of deleting a volume whose
// data it can't prove is held elsewhere.
func (s *BtrfsStorage) QuarantineVolume(_ context.Context, name string) (string, error) {
	return quarantineIn(s.basePath, name)
}

// quarantineIn renames dir/name to a fresh quarantine name in dir and syncs
// the filesystem.
func quarantineIn(dir, name string) (string, error) {
	if name == "" || filepath.Base(name) != name || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("quarantine volume %q: bad name", name)
	}
	src := filepath.Join(dir, name)
	dst := filepath.Join(dir, QuarantinePrefix+name+"-"+time.Now().UTC().Format("20060102T150405.000000000Z"))
	if err := os.Rename(src, dst); err != nil {
		return "", fmt.Errorf("quarantine volume %s: %w", name, err)
	}
	if err := syncFS(dir); err != nil {
		return dst, fmt.Errorf("quarantine volume %s: %w", name, err)
	}
	return dst, nil
}

// RemoveStaleStaging removes receive staging directories (".receive-*") an
// interrupted ReceiveVolume left behind, with any subvolume in them. Call it
// only while no receive can be running, such as at daemon start.
func (s *BtrfsStorage) RemoveStaleStaging(ctx context.Context) (int, error) {
	matches, err := filepath.Glob(filepath.Join(s.basePath, ".receive-*"))
	if err != nil {
		return 0, err
	}
	for _, m := range matches {
		s.discardStaging(ctx, m)
	}
	return len(matches), nil
}

// discardStaging removes a receive staging directory and any subvolume a
// failed receive left in it.
func (s *BtrfsStorage) discardStaging(ctx context.Context, staging string) {
	entries, _ := os.ReadDir(staging)
	for _, e := range entries {
		s.removeSubvolume(ctx, filepath.Join(staging, e.Name())) //nolint:errcheck // best-effort; RemoveAll follows
	}
	os.RemoveAll(staging) //nolint:errcheck // best-effort cleanup
}

// sendStream writes a btrfs send stream, using the helper if configured.
func (s *BtrfsStorage) sendStream(ctx context.Context, snapPath string, w io.Writer) error {
	if s.btrfsHelper != "" {
		cmd := exec.CommandContext(ctx, s.btrfsHelper, "send", snapPath)
		cmd.Stdout = w
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("btrfs send %s: %w: %s", snapPath, err, stderr.String())
		}
		return nil
	}
	return btrfs.Send(snapPath, w)
}

// receiveStream reads a btrfs send stream, using the helper if configured.
func (s *BtrfsStorage) receiveStream(ctx context.Context, destDir string, r io.Reader) error {
	if s.btrfsHelper != "" {
		cmd := exec.CommandContext(ctx, s.btrfsHelper, "receive", destDir)
		cmd.Stdin = r
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("btrfs receive %s: %w: %s", destDir, err, stderr.String())
		}
		return nil
	}
	return btrfs.Receive(destDir, r)
}

// setReadOnly sets the read-only flag using the ioctl interface directly.
// This does not require the btrfs helper because BTRFS_IOC_SUBVOL_SETFLAGS
// works for user-owned subvolumes. It also avoids the CLI's safety check
// that rejects clearing read-only on received subvolumes without -f.
func (s *BtrfsStorage) setReadOnly(_ context.Context, path string, ro bool) error {
	return btrfs.SetReadOnly(path, ro)
}

// SnapshotVolume creates a read-only btrfs snapshot of the named volume.
// Snapshot is stored at basePath/.snapshots/<snapshotName>.
// A volume in a snapshot group snapshots into the same group (no rescan,
// no fallback to a snapshot outside the group).
func (s *BtrfsStorage) SnapshotVolume(ctx context.Context, volumeName, snapshotName string) error {
	snapshotsDir := filepath.Join(s.basePath, ".snapshots")
	if err := os.MkdirAll(snapshotsDir, 0755); err != nil {
		return fmt.Errorf("create snapshots dir: %w", err)
	}
	src := filepath.Join(s.basePath, volumeName)
	dest := filepath.Join(snapshotsDir, snapshotName)
	group, inGroup, err := s.snapshotGroupMembership(ctx, src, 0)
	if err != nil {
		return fmt.Errorf("snapshot volume %s: %w", volumeName, err)
	}
	if err := s.snapshotInGroup(ctx, src, dest, true, group, inGroup); err != nil {
		return fmt.Errorf("snapshot volume %s: %w", volumeName, err)
	}
	return nil
}

// RestoreVolume replaces the named volume with a writable copy of the snapshot.
// A snapshot in a snapshot group is copied into the same group. Membership is
// checked before the volume is deleted, so a membership that can't be read or
// is wrong leaves the volume in place.
func (s *BtrfsStorage) RestoreVolume(ctx context.Context, snapshotName, volumeName string) error {
	snapPath := filepath.Join(s.basePath, ".snapshots", snapshotName)
	volPath := filepath.Join(s.basePath, volumeName)
	group, inGroup, err := s.snapshotGroupMembership(ctx, snapPath, 0)
	if err != nil {
		return fmt.Errorf("restore volume from snapshot: %w", err)
	}
	if err := s.removeSubvolume(ctx, volPath); err != nil {
		return fmt.Errorf("delete volume for restore: %w", err)
	}
	if err := s.snapshotInGroup(ctx, snapPath, volPath, false, group, inGroup); err != nil {
		return fmt.Errorf("restore volume from snapshot: %w", err)
	}
	return nil
}

// CloneVolume materialises a writable copy of the named snapshot at a
// brand-new volume path. Fails if the destination already exists.
// Unlike RestoreVolume, this is non-destructive — it is the primitive
// behind CSI clone-from-snapshot semantics, where the "data source"
// is a snapshot and the resulting PVC is a fresh volume.
func (s *BtrfsStorage) CloneVolume(ctx context.Context, snapshotName, newVolumeName string) error {
	snapPath := filepath.Join(s.basePath, ".snapshots", snapshotName)
	volPath := filepath.Join(s.basePath, newVolumeName)
	if _, err := os.Stat(volPath); err == nil {
		return fmt.Errorf("clone target %s: %w", newVolumeName, os.ErrExist)
	}
	if err := s.refuseGroupedCoWClone(ctx, snapPath, "volume snapshot "+snapshotName); err != nil {
		return err
	}
	if err := btrfs.CreateSnapshot(snapPath, volPath, false); err != nil {
		return fmt.Errorf("clone volume %s from %s: %w", newVolumeName, snapshotName, err)
	}
	return nil
}

// DeleteVolumeSnapshot removes a read-only volume snapshot.
func (s *BtrfsStorage) DeleteVolumeSnapshot(ctx context.Context, snapshotName string) error {
	snapPath := filepath.Join(s.basePath, ".snapshots", snapshotName)
	if err := s.removeSubvolume(ctx, snapPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // already gone
		}
		return fmt.Errorf("delete volume snapshot %s: %w", snapshotName, err)
	}
	return nil
}

// SendVolumeSnapshot writes a btrfs send stream of the named snapshot.
func (s *BtrfsStorage) SendVolumeSnapshot(ctx context.Context, snapshotName string, w io.Writer) error {
	snapPath := filepath.Join(s.basePath, ".snapshots", snapshotName)
	return s.sendStream(ctx, snapPath, w)
}

// DriveSnapshotsDir is the directory, under the drives directory, that holds
// drive snapshots as <drive id>/<snapshot id>. It is never mounted into a VM.
const DriveSnapshotsDir = ".drive-snapshots"

// driveSnapshotPath returns where a drive snapshot lives, refusing IDs that
// could leave the drive snapshots directory.
func (s *BtrfsStorage) driveSnapshotPath(driveID, snapID string) (string, error) {
	for _, id := range []string{driveID, snapID} {
		if id == "" || filepath.Base(id) != id || strings.HasPrefix(id, ".") {
			return "", fmt.Errorf("drive snapshot id %q: %w", id, domain.ErrValidation)
		}
	}
	return filepath.Join(s.basePath, DriveSnapshotsDir, driveID, snapID), nil
}

// SnapshotDrive creates a read-only snapshot of the named volume at
// basePath/.drive-snapshots/<driveID>/<snapID>.
func (s *BtrfsStorage) SnapshotDrive(ctx context.Context, volumeName, driveID, snapID string) error {
	dest, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return fmt.Errorf("create drive snapshots dir: %w", err)
	}
	src := filepath.Join(s.basePath, volumeName)
	// A drive in its snapshot group snapshots into the group as the snapshot
	// is created (no rescan). There is no fallback to a snapshot made outside
	// the group: a denied or failed inherit fails the snapshot.
	group, inGroup, err := s.snapshotGroupMembership(ctx, src, snapshotGroupID(driveID))
	if err != nil {
		return fmt.Errorf("snapshot drive %s: %w", volumeName, err)
	}
	if err := s.snapshotInGroup(ctx, src, dest, true, group, inGroup); err != nil {
		return fmt.Errorf("snapshot drive %s: %w", volumeName, err)
	}
	return nil
}

// snapshotGroupID returns the level-1 qgroup that holds a drive and its
// snapshots. It is derived from the drive's ID, so it stays the same when the
// drive's volume is replaced (staged back, rolled back) and needs no lookup.
func snapshotGroupID(driveID string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(driveID)) //nolint:errcheck // hash writes never fail
	id := h.Sum64() & (1<<48 - 1)
	if id == 0 {
		id = 1
	}
	return btrfs.QgroupID(1, id)
}

// groupMembership is what the quota helper's group-membership prints.
type groupMembership struct {
	Qgroup  string   `json:"qgroup"`
	Parents []string `json:"parents"`
}

// snapshotGroupMembership reads which level-1 qgroup the subvolume at path is
// in, through the quota helper (reading qgroup relations needs
// CAP_SYS_ADMIN). expected names the group it may be in (0: any single
// group). It reports the group and whether path is in it; being in another
// group or in several is an error, and so is any failure to read the
// membership — an error is never taken to mean "in no group". Without the
// quota helper nothing is enforced and path is in no group.
func (s *BtrfsStorage) snapshotGroupMembership(ctx context.Context, path string, expected uint64) (uint64, bool, error) {
	if s.quotaHelper == "" {
		return 0, false, nil
	}
	out, err := s.quotaHelperOutput(ctx, "group-membership", path)
	if err != nil {
		return 0, false, err
	}
	var m groupMembership
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return 0, false, fmt.Errorf("qgroup membership of %s: %w", path, err)
	}
	if m.Parents == nil {
		return 0, false, fmt.Errorf("qgroup membership of %s: no parents list", path)
	}
	parents := make([]uint64, 0, len(m.Parents))
	for _, p := range m.Parents {
		q, err := btrfs.ParseQgroupID(p)
		if err != nil {
			return 0, false, fmt.Errorf("qgroup membership of %s: %w", path, err)
		}
		parents = append(parents, q)
	}
	state, group, err := btrfs.ClassifyMembership(parents, expected)
	if err != nil {
		return 0, false, fmt.Errorf("qgroup membership of %s: %w", path, err)
	}
	return group, state == btrfs.MemberExpected, nil
}

// snapshotInGroup snapshots src as dest. When src is in a snapshot group the
// quota helper makes the snapshot, joining the group as it is created; there
// is no fallback to a snapshot outside the group.
func (s *BtrfsStorage) snapshotInGroup(ctx context.Context, src, dest string, readOnly bool, group uint64, inGroup bool) error {
	if !inGroup {
		return createSnapshot(src, dest, readOnly)
	}
	if s.quotaHelper != "" {
		if err := s.checkGroupInherit(src, group); err != nil {
			return err
		}
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	return s.runQuotaHelper(ctx, "snapshot-inherit", src, filepath.Dir(dest), filepath.Base(dest),
		btrfs.FormatQgroupID(group), mode)
}

// quotaHelperOutput runs the quota helper with args and returns its stdout.
func (s *BtrfsStorage) quotaHelperOutput(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, s.quotaHelper, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nexus-quota %s: %w: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// runQuotaHelper runs the quota helper with args.
func (s *BtrfsStorage) runQuotaHelper(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, s.quotaHelper, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nexus-quota %s: %w: %s", args[0], err, bytes.TrimSpace(out))
	}
	return nil
}

// EnsureSnapshotGroup creates the drive's snapshot group if it is missing,
// limits its exclusive bytes to limitBytes and puts the drive's volume into
// it. It returns "" without the quota helper: nothing is enforced then.
func (s *BtrfsStorage) EnsureSnapshotGroup(ctx context.Context, volumeName, driveID string, limitBytes uint64) (string, error) {
	if s.quotaHelper == "" {
		return "", nil
	}
	if limitBytes == 0 {
		return "", fmt.Errorf("snapshot group limit must be > 0: %w", domain.ErrValidation)
	}
	path := filepath.Join(s.basePath, volumeName)
	_, inGroup, err := s.snapshotGroupMembership(ctx, path, snapshotGroupID(driveID))
	if err != nil {
		return "", fmt.Errorf("snapshot group of drive %s: %w", driveID, err)
	}
	if !inGroup {
		// First join: only with positive evidence that it needs no rescan.
		// A volume already in its group (a re-join after a rollback) may
		// share data with its own snapshots; that is inside the group.
		if err := s.checkFirstJoin(path, volumeName); err != nil {
			return "", err
		}
	}
	q := btrfs.FormatQgroupID(snapshotGroupID(driveID))
	if err := s.runQuotaHelper(ctx, "group-ensure", s.basePath, q, strconv.FormatUint(limitBytes, 10)); err != nil {
		return "", fmt.Errorf("snapshot group of drive %s: %w", driveID, err)
	}
	if err := s.runQuotaHelper(ctx, "group-assign", path, q); err != nil {
		return "", fmt.Errorf("put drive %s into its snapshot group: %w", volumeName, err)
	}
	return q, nil
}

// LimitSnapshotGroup changes an existing snapshot group's limit.
func (s *BtrfsStorage) LimitSnapshotGroup(ctx context.Context, qgroup string, limitBytes uint64) error {
	if s.quotaHelper == "" {
		return nil
	}
	if _, err := btrfs.ParseGroupQgroupID(qgroup); err != nil {
		return fmt.Errorf("%v: %w", err, domain.ErrValidation)
	}
	if limitBytes == 0 {
		return fmt.Errorf("snapshot group limit must be > 0: %w", domain.ErrValidation)
	}
	if err := s.runQuotaHelper(ctx, "group-ensure", s.basePath, qgroup, strconv.FormatUint(limitBytes, 10)); err != nil {
		return fmt.Errorf("limit snapshot group %s: %w", qgroup, err)
	}
	return nil
}

// SnapshotUsage reads a snapshot group's exclusive bytes and limit.
func (s *BtrfsStorage) SnapshotUsage(_ context.Context, qgroup string) (domain.SnapshotGroupUsage, error) {
	q, err := btrfs.ParseGroupQgroupID(qgroup)
	if err != nil {
		return domain.SnapshotGroupUsage{}, fmt.Errorf("%v: %w", err, domain.ErrValidation)
	}
	u, err := btrfs.GetQgroupUsage(s.basePath, q)
	if err != nil {
		return domain.SnapshotGroupUsage{}, fmt.Errorf("snapshot group %s: %w", qgroup, err)
	}
	limit := u.MaxExclusive
	if limit == ^uint64(0) {
		limit = 0
	}
	return domain.SnapshotGroupUsage{UsedBytes: u.Exclusive, LimitBytes: limit}, nil
}

// DriveSnapshotExclusiveBytes measures the bytes only this snapshot holds.
func (s *BtrfsStorage) DriveSnapshotExclusiveBytes(_ context.Context, driveID, snapID string) (uint64, error) {
	path, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return 0, err
	}
	u, err := btrfs.GetQuotaUsage(path)
	if err != nil {
		return 0, fmt.Errorf("drive snapshot %s/%s: %w", driveID, snapID, err)
	}
	return u.Exclusive, nil
}

// DeleteDriveSnapshot removes a drive snapshot; a missing one is no error.
func (s *BtrfsStorage) DeleteDriveSnapshot(ctx context.Context, driveID, snapID string) error {
	path, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := s.removeSubvolume(ctx, path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed since the check above
		}
		return fmt.Errorf("delete drive snapshot %s/%s: %w", driveID, snapID, err)
	}
	os.Remove(filepath.Dir(path)) //nolint:errcheck // only succeeds once the drive has no snapshots left
	return nil
}

// rollbackPrefix names the writable copy a rollback makes beside the volume
// it replaces. Volume names can't start with a dot, so it can't collide.
const rollbackPrefix = ".rollback-"

// RollbackFromDriveSnapshot replaces the existing volume volumeName with a
// writable snapshot of a drive snapshot. The copy is made first, beside the
// volume, so a failure to make it leaves the volume untouched; only then is
// the old volume deleted and the copy renamed into its place.
func (s *BtrfsStorage) RollbackFromDriveSnapshot(ctx context.Context, driveID, snapID, volumeName string) error {
	snapPath, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return err
	}
	if volumeName == "" || filepath.Base(volumeName) != volumeName || strings.HasPrefix(volumeName, ".") {
		return fmt.Errorf("volume name %q: %w", volumeName, domain.ErrValidation)
	}
	volPath := filepath.Join(s.basePath, volumeName)
	if _, err := os.Lstat(volPath); err != nil {
		return fmt.Errorf("roll back volume %s: %w", volumeName, err)
	}
	tmpPath := filepath.Join(s.basePath, rollbackPrefix+volumeName)
	// A crash during an earlier rollback may have left its copy.
	if _, err := os.Lstat(tmpPath); err == nil {
		if err := s.removeSubvolume(ctx, tmpPath); err != nil {
			return fmt.Errorf("remove leftover rollback copy of %s: %w", volumeName, err)
		}
	}
	// The writable copy of a snapshot in the drive's group joins the group
	// as it is created, so a rollback never needs a rescan.
	group, inGroup, err := s.snapshotGroupMembership(ctx, snapPath, snapshotGroupID(driveID))
	if err != nil {
		return fmt.Errorf("copy drive snapshot %s/%s for rollback: %w", driveID, snapID, err)
	}
	if err := s.snapshotInGroup(ctx, snapPath, tmpPath, false, group, inGroup); err != nil {
		return fmt.Errorf("copy drive snapshot %s/%s for rollback: %w", driveID, snapID, err)
	}
	if err := s.removeSubvolume(ctx, volPath); err != nil {
		if rmErr := s.removeSubvolume(context.WithoutCancel(ctx), tmpPath); rmErr != nil {
			return fmt.Errorf("delete volume %s for rollback: %w (and removing the copy: %v)", volumeName, err, rmErr)
		}
		return fmt.Errorf("delete volume %s for rollback: %w", volumeName, err)
	}
	if err := os.Rename(tmpPath, volPath); err != nil {
		return fmt.Errorf("move rolled back copy into %s (it is kept at %s): %w", volumeName, tmpPath, err)
	}
	return nil
}

// CloneFromDriveSnapshot materialises a writable copy of a drive snapshot at
// a brand-new volume path. Fails if the destination already exists.
func (s *BtrfsStorage) CloneFromDriveSnapshot(ctx context.Context, driveID, snapID, newVolumeName string) error {
	snapPath, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return err
	}
	volPath := filepath.Join(s.basePath, newVolumeName)
	if _, err := os.Lstat(volPath); err == nil {
		return fmt.Errorf("clone target %s: %w", newVolumeName, os.ErrExist)
	}
	if err := s.refuseGroupedCoWClone(ctx, snapPath, "drive snapshot "+driveID+"/"+snapID); err != nil {
		return err
	}
	if err := btrfs.CreateSnapshot(snapPath, volPath, false); err != nil {
		return fmt.Errorf("clone volume %s from drive snapshot %s/%s: %w", newVolumeName, driveID, snapID, err)
	}
	return nil
}

var _ domain.DriveSnapshotSpace = (*BtrfsStorage)(nil)
