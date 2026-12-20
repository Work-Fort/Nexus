// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/errdefs"
	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// setSnapshotQuota sets a btrfs qgroup limit on the snapshot's subvolume.
func (r *Runtime) setSnapshotQuota(ctx context.Context, snapshotter, snapName string, sizeBytes int64) error {
	if err := checkRootSizeSupport(snapshotter); err != nil {
		return err
	}
	if r.quotaHelper == "" {
		return fmt.Errorf("quota helper not configured")
	}

	mounts, err := r.client.SnapshotService(snapshotter).Mounts(ctx, snapName)
	if err != nil {
		return fmt.Errorf("get snapshot mounts %s: %w", snapName, err)
	}
	if len(mounts) == 0 {
		return fmt.Errorf("no mounts for snapshot %s", snapName)
	}
	args, err := r.quotaArgs(mounts[0], sizeBytes)
	if err != nil {
		return fmt.Errorf("locate subvolume of snapshot %s: %w", snapName, err)
	}

	cmd := exec.CommandContext(ctx, r.quotaHelper, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %s: %w", r.quotaHelper, strings.Join(args, " "), out, err)
	}

	return nil
}

// tryRootSize reports whether a new rootfs on the configured snapshotter can be
// limited, by limiting an empty throwaway snapshot. Only the mounts of a
// snapshot tell whether an unknown snapshotter supports a root size.
func (r *Runtime) tryRootSize(ctx context.Context, sizeBytes int64) error {
	// The lease keeps the snapshot from GC while it is used, and leaves it to
	// GC if removing it fails.
	ls := r.client.LeasesService()
	lease, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(time.Minute))
	if err != nil {
		return fmt.Errorf("create root size check lease: %w", err)
	}
	ss := r.client.SnapshotService(r.snapshotter)
	key := "nexus-root-size-check-" + nxid.New()
	defer func() {
		// Clean up even if the caller has given up.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
		defer cancel()
		if err := ss.Remove(ctx, key); err != nil && !errdefs.IsNotFound(err) {
			log.Warn("remove root size check snapshot", "snapshot", key, "err", err)
		}
		ls.Delete(ctx, lease) //nolint:errcheck // it expires
	}()
	if _, err := ss.Prepare(leases.WithLease(ctx, lease.ID), key, ""); err != nil {
		return fmt.Errorf("prepare root size check snapshot: %w", err)
	}
	if err := r.setSnapshotQuota(ctx, r.snapshotter, key, sizeBytes); err != nil {
		return fmt.Errorf("set root size quota: %w", err)
	}
	return nil
}

// quotaArgs builds the quota helper arguments that limit the subvolume behind m.
//
// The btrfs snapshotter mounts a subvolume by ID from a block device, so there
// is no path to it: the limit is set by ID through any mount of the filesystem.
// A bind mount names the subvolume directory as its source. Other mounts, such
// as overlayfs's, have no subvolume to limit.
func (r *Runtime) quotaArgs(m mount.Mount, sizeBytes int64) ([]string, error) {
	size := strconv.FormatInt(sizeBytes, 10)
	switch {
	case m.Type == "btrfs":
	case m.Type == "bind" && filepath.IsAbs(m.Source):
		return []string{"set-limit", m.Source, size}, nil
	default:
		return nil, fmt.Errorf("root_size requires the btrfs snapshotter, but the rootfs is a %q mount of %q: %w",
			m.Type, m.Source, domain.ErrValidation)
	}

	id, err := subvolumeID(m.Options)
	if err != nil {
		return nil, err
	}
	find := r.findMount
	if find == nil {
		find = findBtrfsMount
	}
	dir, err := find(m.Source)
	if err != nil {
		return nil, err
	}
	return []string{"set-limit-subvol", dir, strconv.FormatUint(id, 10), size}, nil
}

// subvolumeID reads the subvolid option of a btrfs mount.
func subvolumeID(options []string) (uint64, error) {
	for _, o := range options {
		v, ok := strings.CutPrefix(o, "subvolid=")
		if !ok {
			continue
		}
		id, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid mount option %q: %w", o, err)
		}
		return id, btrfs.CheckSubvolumeID(id)
	}
	return 0, fmt.Errorf("btrfs mount has no subvolid option: %v", options)
}

// findBtrfsMount returns a directory where the btrfs filesystem on source is
// mounted writable.
func findBtrfsMount(source string) (string, error) {
	infos, err := mountinfo.GetMounts(nil)
	if err != nil {
		return "", fmt.Errorf("read mount table: %w", err)
	}
	return selectBtrfsMount(infos, source, deviceNumber, openableDir)
}

// selectBtrfsMount picks the first usable btrfs mount of source. Devices are
// matched by the number of the block device node, so that /dev/mapper names and
// symlinks match, or failing that by path. (The major:minor in the mount table
// is no help: btrfs reports an anonymous device there.)
func selectBtrfsMount(infos []*mountinfo.Info, source string,
	device func(string) (uint64, bool), usable func(string) bool) (string, error) {
	// Later entries hide earlier ones at the same mountpoint.
	visible := make(map[string]*mountinfo.Info, len(infos))
	for _, i := range infos {
		visible[i.Mountpoint] = i
	}

	want, haveWant := device(source)
	for _, i := range infos {
		if i.FSType != "btrfs" || visible[i.Mountpoint] != i ||
			slices.Contains(strings.Split(i.Options, ","), "ro") {
			continue
		}
		got, ok := device(i.Source)
		sameDevice := haveWant && ok && got == want
		if !sameDevice && filepath.Clean(i.Source) != filepath.Clean(source) {
			continue
		}
		if usable(i.Mountpoint) {
			return i.Mountpoint, nil
		}
	}
	return "", fmt.Errorf("no usable btrfs mount of %s", source)
}

// deviceNumber returns the device number of the block device at path.
func deviceNumber(path string) (uint64, bool) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return 0, false
	}
	return uint64(st.Rdev), true
}

// openableDir reports whether the quota helper will be able to open path.
func openableDir(path string) bool {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	unix.Close(fd) //nolint:errcheck // opened only to check access
	return true
}
