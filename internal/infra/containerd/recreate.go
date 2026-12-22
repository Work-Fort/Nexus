// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// recreateTimeout bounds the steps of a container replacement that must finish
// even if the caller gives up.
const recreateTimeout = 30 * time.Second

// snapshotHold keeps a container's writable snapshot alive while the container
// is replaced. Once the old container is deleted the snapshot has no owner until
// the new one references it, so containerd's garbage collector may remove it.
type snapshotHold struct {
	leases leases.Manager
	lease  leases.Lease
	// keep is set while no container refers to the snapshot. A failure then
	// leaves the lease to expire, so the snapshot survives long enough to be
	// recovered.
	keep    bool
	present bool // the snapshot exists
}

// holdSnapshot leases snapKey. The returned context carries the lease, so what
// is created under it is leased too. Call release when done.
func (r *Runtime) holdSnapshot(ctx context.Context, snapshotter, snapKey string) (context.Context, *snapshotHold, error) {
	ls := r.client.LeasesService()
	lease, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(5*time.Minute))
	if err != nil {
		return ctx, nil, fmt.Errorf("create recreate lease for %s: %w", snapKey, err)
	}
	h := &snapshotHold{leases: ls, lease: lease, present: true}
	ctx = leases.WithLease(ctx, lease.ID)
	if err := ls.AddResource(ctx, lease, leases.Resource{ID: snapKey, Type: "snapshots/" + snapshotter}); err != nil {
		if !errdefs.IsNotFound(err) {
			h.release(ctx)
			return ctx, nil, fmt.Errorf("lease snapshot %s: %w", snapKey, err)
		}
		h.present = false
		return ctx, h, nil
	}
	if _, err := r.client.SnapshotService(snapshotter).Stat(ctx, snapKey); err != nil {
		if !errdefs.IsNotFound(err) {
			h.release(ctx)
			return ctx, nil, fmt.Errorf("stat snapshot %s: %w", snapKey, err)
		}
		h.present = false
	}
	return ctx, h, nil
}

func (h *snapshotHold) release(ctx context.Context) {
	if !h.keep {
		h.leases.Delete(context.WithoutCancel(ctx), h.lease) //nolint:errcheck // best-effort; lease also expires
	}
}

// snapshotOpt attaches snapKey to a new container, or builds a fresh snapshot
// from img when it is gone.
func (h *snapshotHold) snapshotOpt(ctx context.Context, id, snapshotter, snapKey string, img client.Image) (client.NewContainerOpts, error) {
	if h.present {
		return client.WithSnapshot(snapKey), nil
	}
	// The writable layer is gone (collected, or removed out of band). Start
	// afresh from the image; prior rootfs changes outside attached drives are
	// lost.
	log.Warn("container snapshot missing, recreating from image", "id", id, "snapshot", snapKey)
	if err := img.Unpack(ctx, snapshotter); err != nil {
		return nil, fmt.Errorf("unpack image for snapshot %s: %w", snapKey, err)
	}
	return client.WithNewSnapshot(snapKey, img), nil
}

// replace deletes old (nil when there is none), leaving its snapshot, and
// creates the replacement.
func (r *Runtime) replace(ctx context.Context, h *snapshotHold, id string, old client.Container, opts []client.NewContainerOpts) (client.Container, error) {
	if old != nil {
		if err := old.Delete(ctx); err != nil {
			return nil, fmt.Errorf("delete container %s: %w", id, err)
		}
	}
	h.keep = true

	// The delete is committed, so a caller giving up must not stop the create.
	createCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
	defer cancel()
	c, err := r.client.NewContainer(createCtx, id, opts...)
	if err != nil {
		return nil, fmt.Errorf("recreate container %s: %w", id, err)
	}
	h.keep = false
	return c, nil
}

// killStaleTask removes a task left on a container that is about to be replaced.
func killStaleTask(ctx context.Context, c client.Container) {
	if task, err := c.Task(ctx, nil); err == nil {
		task.Kill(ctx, syscall.SIGKILL)          //nolint:errcheck // best-effort
		task.Delete(ctx, client.WithProcessKill) //nolint:errcheck // best-effort
	}
}

// Recreate replaces a container with one built from image and opts, as Create
// would, but keeps the existing writable rootfs. A missing container is created
// around the surviving snapshot.
func (r *Runtime) Recreate(ctx context.Context, id, image, runtimeHandler string, opts ...domain.CreateOpt) error {
	ctx = r.nsCtx(ctx)

	var cfg domain.CreateConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	if runtimeHandler == "" {
		runtimeHandler = "io.containerd.runc.v2"
	}
	if err := checkRuntimeDevices(runtimeHandler, cfg.Devices); err != nil {
		return err
	}
	if err := domain.ValidateNestedContainers(runtimeHandler, cfg.NestedContainers); err != nil {
		return err
	}

	var snapshotter, snapKey string
	var labels map[string]string
	old, err := r.client.LoadContainer(ctx, id)
	switch {
	case errdefs.IsNotFound(err):
		old = nil
		// The rootfs may survive on a snapshotter that is no longer configured.
		if snapshotter, snapKey, err = r.activeSnapshot(ctx, id); err != nil {
			return err
		}
	case err != nil:
		return fmt.Errorf("load container %s: %w", id, err)
	default:
		info, err := old.Info(ctx)
		if err != nil {
			return fmt.Errorf("get container info %s: %w", id, err)
		}
		snapshotter, snapKey = r.containerSnapshot(info)
		labels = info.Labels
	}

	ctx, hold, err := r.holdSnapshot(ctx, snapshotter, snapKey)
	if err != nil {
		return err
	}
	defer hold.release(ctx)

	// Everything that can fail on the image, spec or quota happens before the
	// old container is deleted.
	img, err := r.pullImage(ctx, image)
	if err != nil {
		return err
	}
	imgSpec, err := img.Spec(ctx)
	if err != nil {
		return fmt.Errorf("read image config %s: %w", image, err)
	}
	specOpts, err := buildSpecOpts(imgSpec.Config, image, cfg, statHostDevice)
	if err != nil {
		return err
	}
	spec, err := oci.GenerateSpec(ctx, r.client, &containers.Container{ID: id}, specOpts...)
	if err != nil {
		return fmt.Errorf("build spec %s: %w", id, err)
	}
	auditRoot(id, image, cfg, spec)
	if cfg.RootSize > 0 && hold.present {
		if err := r.setSnapshotQuota(ctx, snapshotter, snapKey, cfg.RootSize); err != nil {
			return fmt.Errorf("set root size quota: %w", err)
		}
	}
	snapshotOpt, err := hold.snapshotOpt(ctx, id, snapshotter, snapKey, img)
	if err != nil {
		return err
	}

	labels = maps.Clone(labels)
	if labels == nil {
		labels = map[string]string{}
	}
	delete(labels, labelStopSignal)
	if cfg.StopSignal != 0 {
		labels[labelStopSignal] = strconv.Itoa(cfg.StopSignal)
	}
	containerOpts := []client.NewContainerOpts{
		client.WithImage(img),
		client.WithSnapshotter(snapshotter),
		snapshotOpt,
		client.WithRuntime(runtimeHandler, r.runtimeOptions(ctx, id, runtimeHandler, cfg.NestedContainers)),
		client.WithSpec(spec),
		client.WithAdditionalContainerLabels(labels),
	}

	if old != nil {
		killStaleTask(ctx, old)
	}
	if _, err := r.replace(ctx, hold, id, old, containerOpts); err != nil {
		return err
	}

	if cfg.RootSize > 0 && !hold.present {
		return r.limitFreshSnapshot(ctx, snapshotter, snapKey, cfg.RootSize)
	}
	return nil
}

// limitFreshSnapshot applies the root quota to a snapshot just built from the
// image, even if the caller has given up. If that fails the snapshot is removed:
// it holds nothing yet, it must not be run unlimited, and the next start or
// recreate builds it again. The container is kept so that they can.
func (r *Runtime) limitFreshSnapshot(ctx context.Context, snapshotter, snapKey string, size int64) error {
	quotaCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
	defer cancel()
	err := r.setSnapshotQuota(quotaCtx, snapshotter, snapKey, size)
	if err == nil {
		return nil
	}
	removeCtx, cancelRemove := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
	defer cancelRemove()
	if rerr := r.client.SnapshotService(snapshotter).Remove(removeCtx, snapKey); rerr != nil {
		log.Error("remove snapshot left without its quota", "snapshot", snapKey, "err", rerr)
	}
	return fmt.Errorf("set root size quota: %w", err)
}

// checkRuntimeDevices rejects devices the runtime handler can't take.
func checkRuntimeDevices(runtimeHandler string, devices []domain.DeviceInfo) error {
	if !strings.Contains(runtimeHandler, "kata") {
		return nil
	}
	for _, dev := range devices {
		if domain.IsCDIDevice(dev.HostPath) {
			return fmt.Errorf("kata runtime does not support CDI device %q: %w", dev.HostPath, domain.ErrValidation)
		}
	}
	return nil
}
