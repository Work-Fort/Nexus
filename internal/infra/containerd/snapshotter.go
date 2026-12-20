// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A container stays on the snapshotter it was created with, so after the
// configured one changes a host has containers and snapshots on both. An image
// update creates the container again on the configured one, but its earlier
// rootfs snapshots stay where they are.

const (
	snapshotterBtrfs     = "btrfs"
	snapshotterOverlayfs = "overlayfs"

	activeSnapshotSuffix = "-snap"
)

// noRootSizeSnapshotters are containerd's snapshotters whose snapshots are not
// btrfs subvolumes. Any other is judged by the mounts it returns.
var noRootSizeSnapshotters = []string{
	snapshotterOverlayfs, "fuse-overlayfs", "native", "devmapper", "blockfile", "erofs", "zfs",
}

// checkRootSizeSupport refuses a root size on a snapshotter known not to
// support one.
func checkRootSizeSupport(snapshotter string) error {
	if slices.Contains(noRootSizeSnapshotters, snapshotter) {
		return fmt.Errorf("root_size requires the btrfs snapshotter, not %q: %w", snapshotter, domain.ErrValidation)
	}
	return nil
}

// kataOnBtrfs reports whether a container would combine Kata with the btrfs
// snapshotter, which fails to start under some Kata configurations.
func kataOnBtrfs(runtimeHandler, snapshotter string) bool {
	return strings.Contains(runtimeHandler, "kata") && snapshotter == snapshotterBtrfs
}

// containerSnapshot returns the snapshotter and key of a container's writable
// snapshot.
func (r *Runtime) containerSnapshot(info containers.Container) (snapshotter, key string) {
	snapshotter, key = info.Snapshotter, info.SnapshotKey
	if snapshotter == "" {
		snapshotter = r.snapshotter
	}
	if key == "" {
		key = info.ID + activeSnapshotSuffix
	}
	return snapshotter, key
}

// lookupSnapshot is containerSnapshot by container ID. found is false when
// there is no such container.
func (r *Runtime) lookupSnapshot(ctx context.Context, id string) (snapshotter, key string, found bool, err error) {
	info, err := r.client.ContainerService().Get(ctx, id)
	if errdefs.IsNotFound(err) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("get container info %s: %w", id, err)
	}
	info.ID = id
	snapshotter, key = r.containerSnapshot(info)
	return snapshotter, key, true, nil
}

// activeSnapshot locates the writable snapshot of a container, which may
// survive the container. With neither left it names the configured snapshotter.
func (r *Runtime) activeSnapshot(ctx context.Context, id string) (snapshotter, key string, err error) {
	snapshotter, key, found, err := r.lookupSnapshot(ctx, id)
	if err != nil || found {
		return snapshotter, key, err
	}
	key = id + activeSnapshotSuffix
	snapshotter, found, err = r.findSnapshot(ctx, key)
	if err != nil {
		return "", "", err
	}
	if !found {
		snapshotter = r.snapshotter
	}
	return snapshotter, key, nil
}

// snapshottersFor returns where to look for the rootfs snapshots of a
// container: every snapshotter, as an image update may have moved the container
// away from them. Its own is included even if containerd doesn't list it, so
// that a failure there is reported.
func (r *Runtime) snapshottersFor(ctx context.Context, id string) ([]string, error) {
	snapshotter, _, found, err := r.lookupSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	names, err := r.allSnapshotters(ctx)
	if err != nil {
		return nil, err
	}
	if found && !slices.Contains(names, snapshotter) {
		names = append(names, snapshotter)
	}
	return names, nil
}

// allSnapshotters returns the configured snapshotter, then the others
// containerd has loaded.
func (r *Runtime) allSnapshotters(ctx context.Context) ([]string, error) {
	resp, err := r.client.IntrospectionService().Plugins(ctx, "type=="+string(plugins.SnapshotPlugin))
	if err != nil {
		return nil, fmt.Errorf("list snapshotters: %w", err)
	}
	names := []string{r.snapshotter}
	for _, p := range resp.Plugins {
		if p.InitErr == nil && p.ID != r.snapshotter {
			names = append(names, p.ID)
		}
	}
	return names, nil
}

// hasSnapshot reports whether snapshotter holds the named snapshot.
func (r *Runtime) hasSnapshot(ctx context.Context, snapshotter, name string) (bool, error) {
	_, err := r.client.SnapshotService(snapshotter).Stat(ctx, name)
	if errdefs.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat snapshot %s on %s: %w", name, snapshotter, err)
	}
	return true, nil
}

// findSnapshot returns the snapshotter that holds the named snapshot, trying
// the configured one first.
func (r *Runtime) findSnapshot(ctx context.Context, name string) (snapshotter string, found bool, err error) {
	if ok, err := r.hasSnapshot(ctx, r.snapshotter, name); err != nil || ok {
		return r.snapshotter, ok, err
	}
	names, err := r.allSnapshotters(ctx)
	if err != nil {
		return "", false, err
	}
	for _, s := range names[1:] {
		if ok, err := r.hasSnapshot(ctx, s, name); err != nil || ok {
			return s, ok, err
		}
	}
	return "", false, nil
}

// requireSnapshot checks that a rootfs on target can be based on the named
// snapshot: a snapshot can't have a parent on another snapshotter.
func (r *Runtime) requireSnapshot(ctx context.Context, target, name string) error {
	if ok, err := r.hasSnapshot(ctx, target, name); err != nil || ok {
		return err
	}
	holder, found, err := r.findSnapshot(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("rootfs snapshot %s: %w", name, domain.ErrNotFound)
	}
	return fmt.Errorf("rootfs snapshot %s is on the %s snapshotter and can't be used on %s: %w",
		name, holder, target, domain.ErrValidation)
}

// CheckCloneRootfs reports whether a container created now could be restored
// from the named snapshot.
func (r *Runtime) CheckCloneRootfs(ctx context.Context, snapshotName string) error {
	return r.requireSnapshot(r.nsCtx(ctx), r.snapshotter, snapshotName)
}
