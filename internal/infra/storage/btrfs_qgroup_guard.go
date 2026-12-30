// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// Qgroup consistency across clones (docs/drive-snapshots-design.md, rule 9):
// a brand-new drive starts in no snapshot group. Its first snapshot puts it
// into one, which btrfs can only do without a rescan when the drive shares
// no data with any other volume or snapshot; otherwise the join is refused.
// A drive already in a group can't be CoW-cloned without sharing the
// group's extents with a volume outside it, so such a clone is a full copy
// (send | receive), and only when the caller allows it.

// Replaceable in tests.
var (
	requireQgroupsConsistentFn = btrfs.RequireQgroupsConsistent
	volumeQgroupUsage          = btrfs.GetQuotaUsage
	groupQgroupUsage           = btrfs.GetQgroupUsage
	syncFSFn                   = syncFS
	filesystemSpace            = statfsSpace
)

// statfsSpace returns the bytes available to the daemon and the total size
// of the filesystem holding path.
func statfsSpace(path string) (avail, total uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	bs := uint64(st.Bsize) //nolint:gosec,unconvert // Bsize is positive; its type varies by arch
	return st.Bavail * bs, st.Blocks * bs, nil
}

// errSharesData is the refusal of a first snapshot-group join, and of a CoW
// clone of a grouped drive, when the drive shares data outside its group.
func errSharesData(volumeName string) error {
	return fmt.Errorf("drive volume %s shares data with another volume or snapshot, so it can't join a snapshot group without a quota rescan; "+
		"clone it with allow_full_copy into a new drive and snapshot that: %w", volumeName, domain.ErrInvalidState)
}

// requireConsistent fails closed unless the kernel positively reports the
// drives filesystem's qgroup numbers consistent.
func (s *BtrfsStorage) requireConsistent() error {
	if err := requireQgroupsConsistentFn(s.basePath); err != nil {
		return fmt.Errorf("qgroup numbers of the drives filesystem can't be trusted (%v): %w", err, domain.ErrInvalidState)
	}
	return nil
}

// checkFirstJoin is the positive-evidence gate before an ungrouped volume
// joins its snapshot group: the qgroup numbers must be reported consistent,
// and the volume's own qgroup must hold all it references exclusively.
func (s *BtrfsStorage) checkFirstJoin(path, volumeName string) error {
	// Commit first, so a join right after a CoW clone reads its sharing.
	if err := syncFSFn(s.basePath); err != nil {
		return fmt.Errorf("sync before volume %s joins its snapshot group: %v: %w", volumeName, err, domain.ErrInvalidState)
	}
	if err := s.requireConsistent(); err != nil {
		return err
	}
	u, err := volumeQgroupUsage(path)
	if err != nil {
		return fmt.Errorf("measure volume %s before it joins its snapshot group: %v: %w", volumeName, err, domain.ErrInvalidState)
	}
	if u.Exclusive < u.Referenced {
		return errSharesData(volumeName)
	}
	return nil
}

// checkGroupInherit is the gate before another snapshot inherits into group
// g of an already-grouped volume: sharing among the group's members (its
// snapshots, a rollback) keeps 1/G.Exclusive == 1/G.Referenced, but data
// shared with a volume outside the group would make the inherit leave
// qgroups inconsistent, so it is refused.
func (s *BtrfsStorage) checkGroupInherit(src string, g uint64) error {
	if err := syncFSFn(s.basePath); err != nil {
		return fmt.Errorf("sync before snapshot of %s: %v: %w", src, err, domain.ErrInvalidState)
	}
	if err := s.requireConsistent(); err != nil {
		return err
	}
	u, err := groupQgroupUsage(s.basePath, g)
	if err != nil {
		return fmt.Errorf("measure snapshot group %s of %s: %v: %w", btrfs.FormatQgroupID(g), src, err, domain.ErrInvalidState)
	}
	if u.Exclusive < u.Referenced {
		return fmt.Errorf("snapshot group %s of %s shares data with another volume or snapshot outside it, so a snapshot can't join it without a quota rescan: %w",
			btrfs.FormatQgroupID(g), filepath.Base(src), domain.ErrInvalidState)
	}
	return nil
}

// VolumeInSnapshotGroup reports whether the named volume is in a snapshot
// group. Without the quota helper no volume is.
func (s *BtrfsStorage) VolumeInSnapshotGroup(ctx context.Context, volumeName string) (bool, error) {
	_, in, err := s.snapshotGroupMembership(ctx, filepath.Join(s.basePath, volumeName), 0)
	return in, err
}

// DriveSnapshotInSnapshotGroup reports whether the drive snapshot's own
// subvolume is in a snapshot group. Without the quota helper none is.
func (s *BtrfsStorage) DriveSnapshotInSnapshotGroup(ctx context.Context, driveID, snapID string) (bool, error) {
	snapPath, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return false, err
	}
	_, in, err := s.snapshotGroupMembership(ctx, snapPath, 0)
	return in, err
}

// copyReservations is the bytes full copies in flight will still write, per
// drives filesystem (keyed by base path). It is shared by every owner and
// drive on that filesystem.
var copyReservations = struct {
	mu       sync.Mutex
	inFlight map[string]uint64
}{inFlight: map[string]uint64{}}

// minFreeBytes is the free space a full copy must leave: 5 GiB or 15% of the
// filesystem, whichever is larger.
func minFreeBytes(total uint64) uint64 {
	return max(5<<30, total/100*15)
}

// reserveCopy reserves need bytes on the drives filesystem, failing closed
// when the copy would leave less than minFreeBytes free counting every copy
// in flight. The returned func releases the reservation.
func (s *BtrfsStorage) reserveCopy(need uint64) (func(), error) {
	copyReservations.mu.Lock()
	defer copyReservations.mu.Unlock()
	avail, total, err := filesystemSpace(s.basePath)
	if err != nil {
		return nil, err
	}
	inFlight := copyReservations.inFlight[s.basePath]
	floor := minFreeBytes(total)
	if avail < inFlight || avail-inFlight < need || avail-inFlight-need < floor {
		return nil, fmt.Errorf("full copy needs %d bytes with %d free and %d reserved by copies in flight, and must leave %d free: %w",
			need, avail, inFlight, floor, domain.ErrInvalidState)
	}
	copyReservations.inFlight[s.basePath] = inFlight + need
	var once sync.Once
	return func() {
		once.Do(func() {
			copyReservations.mu.Lock()
			copyReservations.inFlight[s.basePath] -= need
			if copyReservations.inFlight[s.basePath] == 0 {
				delete(copyReservations.inFlight, s.basePath)
			}
			copyReservations.mu.Unlock()
		})
	}, nil
}

// FullCopyVolume copies volume src into a new volume dest that shares no
// data with it: btrfs send of a pinned read-only snapshot of src streamed
// through an io.Pipe into btrfs receive, with no temporary file. The copy
// may not materialise more than maxBytes; sizeBytes > 0 limits dest before
// it is published. The space it needs is measured on the pinned snapshot
// and reserved first (see reserveCopy), and held until dest is published
// and synced, or the staging copy is removed.
func (s *BtrfsStorage) FullCopyVolume(ctx context.Context, src, dest string, maxBytes, sizeBytes uint64) (err error) {
	if src == "" || filepath.Base(src) != src || src[0] == '.' {
		return fmt.Errorf("volume name %q: %w", src, domain.ErrValidation)
	}
	for _, n := range []string{dest} {
		if !validRenameName(n) {
			return fmt.Errorf("volume name %q: %w", n, domain.ErrValidation)
		}
	}
	srcPath := filepath.Join(s.basePath, src)
	destPath := filepath.Join(s.basePath, dest)
	if _, err := os.Lstat(destPath); err == nil {
		return fmt.Errorf("copy target %s: %w", dest, os.ErrExist)
	}
	if s.quotaHelper != "" {
		if err := s.requireConsistent(); err != nil {
			return err
		}
	}

	// Pin the source first: the read-only snapshot is what is measured and
	// sent, so the copy matches it even while src changes. It joins src's
	// group if it has one, so it never leaves qgroups inconsistent.
	snapName := ".copy-" + dest
	snapPath := filepath.Join(s.basePath, snapName)
	if _, err := os.Lstat(snapPath); err == nil {
		if err := s.removeSubvolume(ctx, snapPath); err != nil {
			return fmt.Errorf("remove leftover copy snapshot of %s: %w", src, err)
		}
	}
	group, inGroup, err := s.snapshotGroupMembership(ctx, srcPath, 0)
	if err != nil {
		return fmt.Errorf("copy volume %s: %w", src, err)
	}
	if err := s.snapshotInGroup(ctx, srcPath, snapPath, true, group, inGroup); err != nil {
		return fmt.Errorf("copy volume %s: %w", src, err)
	}
	defer s.removeSubvolume(context.WithoutCancel(ctx), snapPath) //nolint:errcheck // best-effort cleanup
	return s.copyPinned(ctx, snapPath, "volume "+src, dest, maxBytes, sizeBytes)
}

// FullCopyVolumeSnapshot is FullCopyVolume from the existing read-only
// volume snapshot snapshotName (a retained clone snapshot), so the copy and
// the snapshot hold the same data.
func (s *BtrfsStorage) FullCopyVolumeSnapshot(ctx context.Context, snapshotName, dest string, maxBytes, sizeBytes uint64) error {
	if snapshotName == "" || filepath.Base(snapshotName) != snapshotName || snapshotName[0] == '.' {
		return fmt.Errorf("volume name %q: %w", snapshotName, domain.ErrValidation)
	}
	for _, n := range []string{dest} {
		if !validRenameName(n) {
			return fmt.Errorf("volume name %q: %w", n, domain.ErrValidation)
		}
	}
	if _, err := os.Lstat(filepath.Join(s.basePath, dest)); err == nil {
		return fmt.Errorf("copy target %s: %w", dest, os.ErrExist)
	}
	if s.quotaHelper != "" {
		if err := s.requireConsistent(); err != nil {
			return err
		}
	}
	snapPath := filepath.Join(s.basePath, ".snapshots", snapshotName)
	return s.copyPinned(ctx, snapPath, "volume snapshot "+snapshotName, dest, maxBytes, sizeBytes)
}

// FullCopyFromDriveSnapshot copies a drive snapshot into a new volume dest
// that shares no data with it, streaming btrfs send of the (read-only)
// snapshot into btrfs receive, like FullCopyVolume.
func (s *BtrfsStorage) FullCopyFromDriveSnapshot(ctx context.Context, driveID, snapID, dest string, maxBytes, sizeBytes uint64) error {
	snapPath, err := s.driveSnapshotPath(driveID, snapID)
	if err != nil {
		return err
	}
	if dest == "" || filepath.Base(dest) != dest || dest[0] == '.' {
		return fmt.Errorf("volume name %q: %w", dest, domain.ErrValidation)
	}
	if _, err := os.Lstat(filepath.Join(s.basePath, dest)); err == nil {
		return fmt.Errorf("copy target %s: %w", dest, os.ErrExist)
	}
	if s.quotaHelper != "" {
		if err := s.requireConsistent(); err != nil {
			return err
		}
	}
	return s.copyPinned(ctx, snapPath, "drive snapshot "+driveID+"/"+snapID, dest, maxBytes, sizeBytes)
}

// copyPinned measures the read-only subvolume at snapPath after a sync,
// reserves that much space, and streams it into dest. The filesystem is
// synced before the reservation is released, on success and on failure.
func (s *BtrfsStorage) copyPinned(ctx context.Context, snapPath, what, dest string, maxBytes, sizeBytes uint64) (err error) {
	if err := syncFSFn(s.basePath); err != nil {
		return fmt.Errorf("copy %s: %w", what, err)
	}
	used, err := subvolumeUsage(snapPath, 0)
	if err != nil {
		return fmt.Errorf("measure %s: %w", what, err)
	}
	release, err := s.reserveCopy(used)
	if err != nil {
		return fmt.Errorf("copy %s: %w", what, err)
	}
	defer release()
	defer func() {
		if serr := syncFSFn(s.basePath); serr != nil && err == nil {
			err = serr
		}
	}()
	return s.streamCopy(ctx, snapPath, what, dest, maxBytes, sizeBytes)
}

// streamCopy receives a btrfs send of the read-only subvolume at snapPath
// into a private staging directory, through an io.Pipe, checks it, limits
// it and only then publishes it as volume dest. A failure or cancel removes
// the staging copy.
func (s *BtrfsStorage) streamCopy(ctx context.Context, snapPath, what, dest string, maxBytes, sizeBytes uint64) (err error) {
	src := what
	snapName := filepath.Base(snapPath)
	destPath := filepath.Join(s.basePath, dest)
	staging, err := os.MkdirTemp(s.basePath, ".receive-*")
	if err != nil {
		return fmt.Errorf("copy %s: staging dir: %w", src, err)
	}
	defer func() {
		if err != nil {
			s.discardStaging(context.WithoutCancel(ctx), staging)
			return
		}
		os.Remove(staging) //nolint:errcheck // empty after the rename
	}()

	pr, pw := io.Pipe()
	sendDone := make(chan error, 1)
	go func() {
		e := s.sendStream(ctx, snapPath, pw)
		pw.CloseWithError(e) //nolint:errcheck // always nil
		sendDone <- e
	}()
	stream := btrfs.NewBoundedStreamReader(pr, snapName, maxBytes)
	recvErr := s.receiveStream(ctx, staging, stream)
	pr.CloseWithError(errors.New("receive finished")) //nolint:errcheck // unblocks the sender
	sendErr := <-sendDone
	if verr := stream.Err(); verr != nil {
		return fmt.Errorf("copy %s: %w: %w", src, verr, domain.ErrValidation)
	}
	if recvErr != nil {
		return fmt.Errorf("copy %s: %w", src, recvErr)
	}
	if sendErr != nil {
		return fmt.Errorf("copy %s: %w", src, sendErr)
	}
	receivedPath := filepath.Join(staging, snapName)
	if fi, err := os.Lstat(receivedPath); err != nil || !fi.IsDir() {
		return fmt.Errorf("copy %s: no subvolume received: %w", src, domain.ErrValidation)
	}
	if maxBytes > 0 {
		if err := checkUsage(receivedPath, maxBytes); err != nil {
			return fmt.Errorf("copy %s: %w", src, err)
		}
	}
	if err := s.setReadOnly(ctx, receivedPath, false); err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	if sizeBytes > 0 && s.quotaHelper != "" {
		if err := s.setQuotaPath(ctx, receivedPath, sizeBytes); err != nil {
			return fmt.Errorf("limit copy of %s: %w", src, err)
		}
	}
	if err := os.Rename(receivedPath, destPath); err != nil {
		return fmt.Errorf("publish copy of %s: %w", src, err)
	}
	return nil
}

// setQuotaPath limits the subvolume at path (inside the drives directory) to
// sizeBytes.
func (s *BtrfsStorage) setQuotaPath(ctx context.Context, path string, sizeBytes uint64) error {
	return s.runQuotaHelper(ctx, "set-limit", path, strconv.FormatUint(sizeBytes, 10))
}

// refuseGroupedCoWClone fails with domain.ErrInvalidState when the subvolume
// at path is in a snapshot group: a copy-on-write clone of it outside the
// group would leave the qgroup numbers inconsistent until a rescan.
func (s *BtrfsStorage) refuseGroupedCoWClone(ctx context.Context, path, what string) error {
	_, in, err := s.snapshotGroupMembership(ctx, path, 0)
	if err != nil {
		return fmt.Errorf("snapshot group of %s: %w", what, err)
	}
	if in {
		return fmt.Errorf("%s is in a snapshot group, so a copy-on-write clone of it would share data with the group; "+
			"clone its drive with allow_full_copy instead: %w", what, domain.ErrInvalidState)
	}
	return nil
}

// DetachSnapshotGroup takes the drive's volume out of its snapshot group and
// destroys the group, through the quota helper, which refuses while the
// group has another member. Idempotent; nothing to do without the helper.
func (s *BtrfsStorage) DetachSnapshotGroup(ctx context.Context, volumeName, driveID string) error {
	if s.quotaHelper == "" {
		return nil
	}
	q := btrfs.FormatQgroupID(snapshotGroupID(driveID))
	if err := s.runQuotaHelper(ctx, "group-detach", filepath.Join(s.basePath, volumeName), q); err != nil {
		return fmt.Errorf("detach drive %s from its snapshot group: %w", volumeName, err)
	}
	return nil
}

var (
	_ domain.VolumeFullCopier      = (*BtrfsStorage)(nil)
	_ domain.SnapshotGroupDetacher = (*BtrfsStorage)(nil)
)
