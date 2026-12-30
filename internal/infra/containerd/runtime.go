// SPDX-License-Identifier: Apache-2.0

// Package containerd implements domain.Runtime using the containerd Go client.
package containerd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/pkg/nxid"
	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/images/archive"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
)

const (
	// labelStopSignal stores the numeric signal to send when stopping
	// a container. Init containers need a specific signal because PID 1
	// ignores SIGTERM:
	//   - systemd: SIGRTMIN+3 (37) for orderly shutdown
	//   - busybox init (Alpine): SIGUSR2 (12) for poweroff
	// Non-init containers omit this label and get SIGTERM.
	labelStopSignal = "nexus/stop-signal"
)

// Runtime implements domain.Runtime backed by containerd.
type Runtime struct {
	client      *client.Client
	namespace   string
	snapshotter string
	quotaHelper string // path to nexus-quota binary, empty to skip
	vmLogger    string // nexus-vm-logger binary, looked up at each start
	vmmKiller   string // nexus-vmm-kill binary, looked up when needed; see SetVMMKiller
	// findMount locates a btrfs mount by device; nil means findBtrfsMount.
	findMount func(source string) (string, error)

	kataConfigDir string     // see SetKataConfigDir
	kataConfigMu  sync.Mutex // guards the contents of kataConfigDir

	// registry, when set, supplies the resolver (CA trust, origin-pinned
	// credentials) for every pull and revalidates warm-cache images from
	// trusted registries. See SetRegistryAuth.
	registry *registryauth.Auth
	// authorizePull revalidates a cached image against its registry with
	// the configured credentials before reuse; nil uses resolveDigest.
	authorizePull func(ctx context.Context, ref string) (digest.Digest, error)

	distroMu    sync.RWMutex             // guards distroCache
	distroCache map[digest.Digest]string // image target digest -> distro ID
}

// New connects to containerd at the given socket path and returns a Runtime
// scoped to the given namespace.
func New(socketPath, namespace, snapshotter, quotaHelper string) (*Runtime, error) {
	c, err := client.New(socketPath)
	if err != nil {
		return nil, fmt.Errorf("connect to containerd: %w", err)
	}
	if snapshotter == "" {
		snapshotter = "overlayfs"
	}
	return &Runtime{
		client:      c,
		namespace:   namespace,
		snapshotter: snapshotter,
		quotaHelper: quotaHelper,
		vmLogger:    DefaultVMLogger,
		vmmKiller:   DefaultVMMKiller,
	}, nil
}

// SetVMLogger sets the program that logs VMs' output, a path or a name to
// look up in PATH. With "" runc VMs' output is logged without each line's
// stream and time, and Kata VMs' output is discarded.
func (r *Runtime) SetVMLogger(name string) { r.vmLogger = name }

// SetVMMKiller sets the helper (a path or a name to look up in PATH) that
// force-kills the root-owned hypervisor of a Kata guest whose shim no longer
// answers. With "" such a guest's task can't be reaped until it is killed by
// hand.
func (r *Runtime) SetVMMKiller(name string) { r.vmmKiller = name }

// Close closes the underlying containerd client connection.
func (r *Runtime) Close() error {
	return r.client.Close()
}

// Ping verifies that containerd is reachable by calling Version().
func (r *Runtime) Ping(ctx context.Context) error {
	_, err := r.client.Version(r.nsCtx(ctx))
	return err
}

// nsCtx returns a context with the containerd namespace set.
func (r *Runtime) nsCtx(ctx context.Context) context.Context {
	return namespaces.WithNamespace(ctx, r.namespace)
}

// ImageRecord describes an image stored in containerd's configured namespace.
type ImageRecord struct {
	Ref       string
	ID        string
	SizeBytes int64
	CreatedAt time.Time
}

func classifyPullError(namespace, image string, err error) error {
	if err == nil {
		return nil
	}
	lower := strings.ToLower(err.Error())
	if errdefs.IsNotFound(err) ||
		errdefs.IsInvalidArgument(err) ||
		errdefs.IsFailedPrecondition(err) ||
		strings.HasPrefix(image, "localhost/") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "manifest unknown") ||
		strings.Contains(lower, "name unknown") ||
		strings.Contains(lower, "invalid reference") ||
		strings.Contains(lower, "pull access denied") ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "401") ||
		strings.Contains(lower, "403") ||
		strings.Contains(lower, "404") {
		return fmt.Errorf("pull image %s (not present in containerd namespace %q): %v: %w", image, namespace, err, domain.ErrValidation)
	}
	return fmt.Errorf("pull image %s: %v: %w", image, err, domain.ErrUnavailable)
}

func imageRecordFromClient(ctx context.Context, img client.Image) ImageRecord {
	size, _ := img.Size(ctx)
	var id string
	if d := img.Target().Digest; d != "" {
		id = d.String()
	}
	var createdAt time.Time
	if meta := img.Metadata(); !meta.CreatedAt.IsZero() {
		createdAt = meta.CreatedAt.UTC()
	}
	return ImageRecord{
		Ref:       img.Name(),
		ID:        id,
		SizeBytes: size,
		CreatedAt: createdAt,
	}
}

// SetRegistryAuth makes every pull use a's CA trust bundle and origin-pinned
// registry credentials, and requires cached images from a's trusted
// registries to be re-authorized against the registry before reuse. nil
// restores anonymous pulls with containerd's default resolver.
func (r *Runtime) SetRegistryAuth(a *registryauth.Auth) { r.registry = a }

func (r *Runtime) pullOpts(ctx context.Context) []client.RemoteOpt {
	opts := []client.RemoteOpt{
		client.WithPullUnpack,
		client.WithPullSnapshotter(r.snapshotter),
	}
	if r.registry != nil {
		opts = append(opts, client.WithResolver(r.registry.Resolver(ctx)))
	}
	return opts
}

// resolveDigest asks the registry for ref's manifest digest using the
// configured credentials.
func (r *Runtime) resolveDigest(ctx context.Context, ref string) (digest.Digest, error) {
	ctx, cancel := context.WithTimeout(ctx, registryauth.DefaultResolveTimeout)
	defer cancel()
	_, desc, err := r.registry.Resolver(ctx).Resolve(ctx, ref)
	if err != nil {
		return "", err
	}
	return desc.Digest, nil
}

// needsPullAuthorization reports whether a cached copy of image may only be
// reused after the caller's credentials are re-checked at the registry: the
// image comes from a registry trusted with credentials, i.e. it may be
// private, and a previous caller's pull must not authorize this one.
func (r *Runtime) needsPullAuthorization(image string) bool {
	return r.registry != nil && r.registry.TrustedHost(registryauth.RegistryHost(image))
}

// authorizeCached re-authorizes a warm-cache image. It returns false when the
// registry now serves a different digest for the reference (fall through to a
// full pull), and an error when the registry refuses the caller.
func (r *Runtime) authorizeCached(ctx context.Context, image string, img client.Image) (bool, error) {
	if !r.needsPullAuthorization(image) {
		return true, nil
	}
	check := r.authorizePull
	if check == nil {
		check = r.resolveDigest
	}
	d, err := check(ctx, image)
	if err != nil {
		return false, classifyPullError(r.namespace, image, fmt.Errorf("authorize cached image: %w", err))
	}
	return d == img.Target().Digest, nil
}

// pullImage ensures the image is available and unpacked locally. It checks the
// local content store first (fast path for images already pulled or imported),
// unpacks if needed, and falls back to a full Pull if the image is absent.
// Cached images from trusted (possibly private) registries are re-authorized
// with the configured credentials first.
func (r *Runtime) pullImage(ctx context.Context, image string) (client.Image, error) {
	if img, err := r.client.GetImage(ctx, image); err == nil {
		ok, aerr := r.authorizeCached(ctx, image, img)
		if aerr != nil {
			return nil, aerr
		}
		if ok {
			if unpacked, _ := img.IsUnpacked(ctx, r.snapshotter); unpacked {
				return img, nil
			}
			if err := img.Unpack(ctx, r.snapshotter); err == nil {
				return img, nil
			}
		}
	}
	img, err := r.client.Pull(ctx, image, r.pullOpts(ctx)...)
	if err != nil {
		return nil, classifyPullError(r.namespace, image, err)
	}
	return img, nil
}

// ListImages returns all images present in containerd's configured namespace, sorted by ref.
func (r *Runtime) ListImages(ctx context.Context) ([]ImageRecord, error) {
	ctx = r.nsCtx(ctx)
	imgs, err := r.client.ListImages(ctx)
	if err != nil {
		return nil, fmt.Errorf("list images: %w", err)
	}
	out := make([]ImageRecord, 0, len(imgs))
	for _, img := range imgs {
		out = append(out, imageRecordFromClient(ctx, img))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Ref < out[j].Ref
	})
	return out, nil
}

// InspectImage looks up ref in containerd's configured namespace.
func (r *Runtime) InspectImage(ctx context.Context, ref string) (ImageRecord, bool, error) {
	ctx = r.nsCtx(ctx)
	img, err := r.client.GetImage(ctx, ref)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return ImageRecord{}, false, nil
		}
		return ImageRecord{}, false, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	return imageRecordFromClient(ctx, img), true, nil
}

// PullImage pulls and unpacks ref into containerd's configured namespace.
func (r *Runtime) PullImage(ctx context.Context, ref string) (ImageRecord, error) {
	ctx = r.nsCtx(ctx)
	img, err := r.client.Pull(ctx, ref, r.pullOpts(ctx)...)
	if err != nil {
		return ImageRecord{}, classifyPullError(r.namespace, ref, err)
	}
	return imageRecordFromClient(ctx, img), nil
}

// Create pulls the given image (if not already present) and creates a
// container with the specified runtime handler.
//
// We read the image config from the content store and build the OCI spec
// manually instead of using oci.WithImageConfig, which performs a client-side
// overlay mount to resolve supplemental groups from /etc/group inside the
// image. That mount requires CAP_SYS_ADMIN, preventing nexus from running
// as an unprivileged systemd user service.
//
// Trade-off: named USER directives (e.g. "USER nginx") cannot be resolved
// to a UID without mounting the rootfs. We support numeric UIDs only.
// See README.md "Known Limitations" for details.
func (r *Runtime) Create(ctx context.Context, id, image, runtimeHandler string, opts ...domain.CreateOpt) error {
	ctx = r.nsCtx(ctx)
	plan, err := r.planCreate(ctx, id, image, runtimeHandler, opts)
	if err != nil {
		return err
	}
	img, createCfg, runtimeHandler := plan.img, plan.cfg, plan.runtimeHandler
	auditRoot(id, image, createCfg, plan.spec)

	containerOpts := []client.NewContainerOpts{
		client.WithImage(img),
		client.WithSnapshotter(r.snapshotter),
		client.WithNewSnapshot(id+"-snap", img),
		client.WithRuntime(runtimeHandler, r.runtimeOptions(ctx, id, runtimeHandler, createCfg.NestedContainers)),
		client.WithSpec(plan.spec),
	}
	if createCfg.StopSignal != 0 {
		containerOpts = append(containerOpts,
			client.WithAdditionalContainerLabels(map[string]string{
				labelStopSignal: strconv.Itoa(createCfg.StopSignal),
			}))
	}
	if kataOnBtrfs(runtimeHandler, r.snapshotter) {
		log.Warn("Kata container on the btrfs snapshotter: its rootfs reaches Kata as a block device, "+
			"and the VM won't start if Kata is configured not to use block devices",
			"id", id, "runtime", runtimeHandler)
	}
	container, err := r.client.NewContainer(ctx, id, containerOpts...)
	if err != nil {
		// Don't leave the new snapshot for a later container with this ID to
		// find. If something already existed, the snapshot may not be ours.
		if !errdefs.IsAlreadyExists(err) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
			defer cancel()
			if rerr := r.client.SnapshotService(r.snapshotter).Remove(cleanupCtx, id+activeSnapshotSuffix); rerr != nil && !errdefs.IsNotFound(rerr) {
				log.Error("remove snapshot of a container that wasn't created", "id", id, "err", rerr)
			}
		}
		return fmt.Errorf("create container %s: %w", id, err)
	}

	if createCfg.RootSize > 0 {
		if err := r.setSnapshotQuota(ctx, r.snapshotter, id+"-snap", createCfg.RootSize); err != nil {
			// Remove the container we just created, even if the caller has
			// given up.
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
			defer cancel()
			if derr := container.Delete(cleanupCtx, client.WithSnapshotCleanup); derr != nil {
				log.Error("remove container left without its root size", "id", id, "err", derr)
			}
			return fmt.Errorf("set root size quota: %w", err)
		}
	}

	return nil
}

// CheckCreate pulls and unpacks image if needed, and reports the errors Create
// would return for the same arguments, without creating the container.
func (r *Runtime) CheckCreate(ctx context.Context, id, image, runtimeHandler string, opts ...domain.CreateOpt) error {
	ctx = r.nsCtx(ctx)
	plan, err := r.planCreate(ctx, id, image, runtimeHandler, opts)
	if err != nil {
		return err
	}
	if plan.cfg.RootSize > 0 {
		return r.tryRootSize(ctx, plan.cfg.RootSize)
	}
	return nil
}

// createPlan is what Create needs to build a container.
type createPlan struct {
	cfg            domain.CreateConfig
	img            client.Image
	runtimeHandler string
	spec           *oci.Spec
}

// planCreate does the steps of Create that come before it changes anything:
// checking the options, making the image available and building the spec.
func (r *Runtime) planCreate(ctx context.Context, id, image, runtimeHandler string, opts []domain.CreateOpt) (*createPlan, error) {
	p := &createPlan{runtimeHandler: runtimeHandler}
	if p.runtimeHandler == "" {
		p.runtimeHandler = "io.containerd.runc.v2"
	}
	for _, opt := range opts {
		opt(&p.cfg)
	}
	if p.cfg.RootSize > 0 {
		if err := checkRootSizeSupport(r.snapshotter); err != nil {
			return nil, err
		}
	}
	if err := checkRuntimeDevices(p.runtimeHandler, p.cfg.Devices); err != nil {
		return nil, err
	}
	if err := domain.ValidateNestedContainers(p.runtimeHandler, p.cfg.NestedContainers); err != nil {
		return nil, err
	}

	var err error
	if p.img, err = r.pullImage(ctx, image); err != nil {
		return nil, err
	}
	imgSpec, err := p.img.Spec(ctx)
	if err != nil {
		return nil, fmt.Errorf("read image config %s: %w", image, err)
	}
	specOpts, err := buildSpecOpts(imgSpec.Config, image, p.cfg, statHostDevice)
	if err != nil {
		return nil, err
	}
	if p.spec, err = oci.GenerateSpec(ctx, r.client, &containers.Container{ID: id}, specOpts...); err != nil {
		return nil, fmt.Errorf("build spec %s: %w", id, err)
	}
	return p, nil
}

// SetSnapshotQuota sets a btrfs qgroup limit on a container's writable
// snapshot, "<containerID>-snap". Exposed for use by the expand endpoint.
func (r *Runtime) SetSnapshotQuota(ctx context.Context, snapName string, sizeBytes int64) error {
	ctx = r.nsCtx(ctx)
	snapshotter, key, err := r.activeSnapshot(ctx, strings.TrimSuffix(snapName, activeSnapshotSuffix))
	if err != nil {
		return err
	}
	return r.setSnapshotQuota(ctx, snapshotter, key, sizeBytes)
}

// SnapshotRootfs creates a read-only snapshot of the container's rootfs
// writable layer using containerd's snapshotter API. This delegates the
// actual copy-on-write operation to containerd (which has access to its
// internal data directories), making it work with any snapshotter backend.
//
// Internally: commits the active snapshot to a committed snapshot under
// snapshotName, then prepares a fresh active snapshot so the container
// keeps a writable layer. A temporary lease protects the committed
// snapshot from GC between commit and prepare.
//
// The container must be stopped: committing replaces the active layer, so a
// running task would keep writing to the old one (lost on btrfs, or mutating
// the committed snapshot on overlayfs).
func (r *Runtime) SnapshotRootfs(ctx context.Context, containerID, snapshotName string) error {
	ctx = r.nsCtx(ctx)
	snapshotter, activeKey, err := r.activeSnapshot(ctx, containerID)
	if err != nil {
		return err
	}

	// Create a temporary lease to protect the committed snapshot from GC
	// between the Commit (which removes the active snapshot) and the
	// Prepare (which creates a new active referencing the committed one).
	ls := r.client.LeasesService()
	lease, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(1*time.Minute))
	if err != nil {
		return fmt.Errorf("create snapshot lease: %w", err)
	}
	defer ls.Delete(ctx, lease) //nolint:errcheck

	leasedCtx := leases.WithLease(ctx, lease.ID)
	ss := r.client.SnapshotService(snapshotter)

	// Commit the active snapshot to a read-only committed snapshot.
	// This creates a COW copy and removes the active snapshot.
	if err := ss.Commit(leasedCtx, snapshotName, activeKey); err != nil {
		return fmt.Errorf("commit rootfs snapshot %s: %w", containerID, err)
	}

	// Re-create the active snapshot from the committed one so the container
	// retains a writable rootfs layer.
	if _, err := ss.Prepare(leasedCtx, activeKey, snapshotName); err != nil {
		return fmt.Errorf("re-prepare active snapshot %s: %w", containerID, err)
	}

	return nil
}

// RestoreRootfs replaces the container's rootfs writable layer with a fresh
// copy of the named snapshot. The container must be stopped. A temporary
// lease protects the committed snapshot from GC between remove and prepare.
//
// A snapshot that is missing, or on another snapshotter than the container, is
// refused before the current layer is removed.
func (r *Runtime) RestoreRootfs(ctx context.Context, snapshotName, containerID string) error {
	ctx = r.nsCtx(ctx)
	snapshotter, activeKey, err := r.activeSnapshot(ctx, containerID)
	if err != nil {
		return err
	}
	if err := r.requireSnapshot(ctx, snapshotter, snapshotName); err != nil {
		return err
	}

	ls := r.client.LeasesService()
	lease, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(1*time.Minute))
	if err != nil {
		return fmt.Errorf("create restore lease: %w", err)
	}
	defer ls.Delete(ctx, lease) //nolint:errcheck

	leasedCtx := leases.WithLease(ctx, lease.ID)
	ss := r.client.SnapshotService(snapshotter)

	// Remove the current active snapshot. After this, the committed
	// snapshotName has no children — the lease prevents GC collection.
	if err := ss.Remove(leasedCtx, activeKey); err != nil {
		return fmt.Errorf("remove active snapshot for restore: %w", err)
	}

	// Create a new active snapshot from the saved committed snapshot.
	if _, err := ss.Prepare(leasedCtx, activeKey, snapshotName); err != nil {
		return fmt.Errorf("restore rootfs from snapshot %s: %w", snapshotName, err)
	}

	return nil
}

// DeleteRootfsSnapshot removes a rootfs snapshot from every snapshotter that
// holds it, which need not be the one its container is on now.
// A snapshot that is already gone is not an error. A snapshot that other
// snapshots or containers are still based on returns an error wrapping
// domain.ErrSnapshotInUse.
func (r *Runtime) DeleteRootfsSnapshot(ctx context.Context, snapshotName string) error {
	ctx = r.nsCtx(ctx)
	containerID, _, _ := strings.Cut(snapshotName, "@")
	names, err := r.snapshottersFor(ctx, containerID)
	if err != nil {
		return err
	}
	var inUse error
	var errs []error
	for _, name := range names {
		err := mapSnapshotRemoveErr(snapshotName, r.client.SnapshotService(name).Remove(ctx, snapshotName))
		if errors.Is(err, domain.ErrSnapshotInUse) {
			inUse = err
		} else if err != nil {
			errs = append(errs, err)
		}
	}
	// Callers let ErrSnapshotInUse pass, so it must not hide another failure.
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return inUse
}

// mapSnapshotRemoveErr translates containerd's errors from removing a
// snapshot into the runtime port's contract.
func mapSnapshotRemoveErr(name string, err error) error {
	switch {
	case err == nil, errdefs.IsNotFound(err):
		return nil
	case errdefs.IsFailedPrecondition(err):
		return fmt.Errorf("remove rootfs snapshot %s: %w: %w", name, domain.ErrSnapshotInUse, err)
	default:
		return fmt.Errorf("remove rootfs snapshot %s: %w", name, err)
	}
}

// CleanupRootfsSnapshots removes every committed rootfs snapshot named
// "<containerID>@*", children before parents. Snapshots that another
// container (such as a clone) still builds on are kept, along with their
// ancestors.
func (r *Runtime) CleanupRootfsSnapshots(ctx context.Context, containerID string) error {
	ctx = r.nsCtx(ctx)
	names, err := r.snapshottersFor(ctx, containerID)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if err := r.cleanupRootfsSnapshots(ctx, name, containerID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *Runtime) cleanupRootfsSnapshots(ctx context.Context, snapshotter, containerID string) error {
	ss := r.client.SnapshotService(snapshotter)

	prefix := containerID + "@"
	parents := map[string]string{}
	if err := ss.Walk(ctx, func(_ context.Context, info snapshots.Info) error {
		if strings.HasPrefix(info.Name, prefix) {
			parents[info.Name] = info.Parent
		}
		return nil
	}); err != nil {
		return fmt.Errorf("list rootfs snapshots for %s on %s: %w", containerID, snapshotter, err)
	}
	return removeSnapshotChain(ctx, parents, func(ctx context.Context, name string) error {
		return mapSnapshotRemoveErr(name, ss.Remove(ctx, name))
	})
}

// removeSnapshotChain removes the named snapshots leaf-first. parents maps
// each snapshot to its parent. A snapshot whose removal reports
// domain.ErrSnapshotInUse is kept, and so are its ancestors. Other errors are
// collected and returned once every removable snapshot has been tried.
func removeSnapshotChain(ctx context.Context, parents map[string]string, remove func(context.Context, string) error) error {
	remaining := make(map[string]string, len(parents))
	for name, parent := range parents {
		remaining[name] = parent
	}
	var errs []error
	for len(remaining) > 0 {
		hasChild := map[string]bool{}
		for _, parent := range remaining {
			hasChild[parent] = true
		}
		var leaves []string
		for name := range remaining {
			if !hasChild[name] {
				leaves = append(leaves, name)
			}
		}
		if len(leaves) == 0 {
			break // a cycle; can't happen in containerd, but don't spin
		}
		sort.Strings(leaves)
		for _, name := range leaves {
			parent := remaining[name]
			delete(remaining, name)
			err := remove(ctx, name)
			if err == nil {
				continue
			}
			// The snapshot stays, so its ancestors can't be removed either.
			for p := parent; p != ""; {
				next, ok := remaining[p]
				if !ok {
					break
				}
				delete(remaining, p)
				p = next
			}
			if !errors.Is(err, domain.ErrSnapshotInUse) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Start recreates the container from its existing snapshot and starts a new
// task. Recreating ensures that any updated configuration (e.g. env vars)
// takes effect. If a stale task exists from a previous daemon lifecycle, it
// is cleaned up first.
func (r *Runtime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return fmt.Errorf("load container %s: %w", id, err)
	}

	// Clean up any stale task left behind by a previous daemon lifecycle.
	killStaleTask(ctx, container)

	// Read existing container state before deletion.
	spec, err := container.Spec(ctx)
	if err != nil {
		return fmt.Errorf("get spec %s: %w", id, err)
	}
	labels, _ := container.Labels(ctx)
	info, err := container.Info(ctx)
	if err != nil {
		return fmt.Errorf("get container info %s: %w", id, err)
	}

	// Apply create opts to get updated config.
	var cfg domain.CreateConfig
	for _, o := range opts {
		o(&cfg)
	}

	snapshotter, snapKey := r.containerSnapshot(info)

	// Hold a short GC lease across delete+recreate.
	ctx, hold, err := r.holdSnapshot(ctx, snapshotter, snapKey)
	if err != nil {
		return err
	}
	defer hold.release(ctx)

	// Do everything that can fail on the image, spec or snapshotter before
	// deleting the container, so a failure leaves the existing record intact.
	img, err := r.client.GetImage(ctx, info.Image)
	if err != nil {
		return fmt.Errorf("get image %s: %w", info.Image, err)
	}
	if cfg.Env != nil {
		imgSpec, err := img.Spec(ctx)
		if err != nil {
			return fmt.Errorf("read image config %s: %w", info.Image, err)
		}
		env, err := rebuildEnv(imgSpec.Config.Env, cfg.Env, cfg.Devices, cdi.DefaultDirs)
		if err != nil {
			return fmt.Errorf("rebuild env %s: %w", id, err)
		}
		spec.Process.Env = env
	}
	refreshSpecOnStart(spec, cfg)
	if err := applyDeviceRefresh(spec, cfg.RefreshDevices, cfg.Devices, statHostDevice, cdi.DefaultDirs); err != nil {
		return fmt.Errorf("refresh devices %s: %w", id, err)
	}

	// Setting the limit again is harmless, and restores one that was lost.
	if cfg.RootSize > 0 && hold.present {
		if err := r.setSnapshotQuota(ctx, snapshotter, snapKey, cfg.RootSize); err != nil {
			return fmt.Errorf("set root size quota: %w", err)
		}
	}
	snapshotOpt, err := hold.snapshotOpt(ctx, id, snapshotter, snapKey, img)
	if err != nil {
		return err
	}
	containerOpts := []client.NewContainerOpts{
		client.WithImage(img),
		client.WithSnapshotter(snapshotter),
		snapshotOpt,
		client.WithRuntime(info.Runtime.Name, r.runtimeOptions(ctx, id, info.Runtime.Name, cfg.NestedContainers)),
		client.WithSpec(spec),
	}
	if len(labels) > 0 {
		containerOpts = append(containerOpts, client.WithAdditionalContainerLabels(labels))
	}

	newContainer, err := r.replace(ctx, hold, id, container, containerOpts)
	if err != nil {
		return err
	}

	// A fresh snapshot can only be limited once it exists.
	if cfg.RootSize > 0 && !hold.present {
		if err := r.limitFreshSnapshot(ctx, snapshotter, snapKey, cfg.RootSize); err != nil {
			return err
		}
	}

	notCaptured, err := r.startTask(ctx, newContainer, cfg.LogPath, info.Runtime.Name)
	if err != nil {
		return err
	}
	if cfg.LogPath != "" && cfg.OnLogCapture != nil {
		cfg.OnLogCapture(notCaptured)
	}
	return nil
}

// rebuildEnv returns the env of a restarted container: the image defaults,
// overlaid with the user's env, then with what its CDI devices add, in the same
// order Create applies them. Variables the user removed are dropped.
func rebuildEnv(imageEnv, userEnv []string, devices []domain.DeviceInfo, cdiDirs []string) ([]string, error) {
	envMap := make(map[string]string)
	overlay := func(env []string) {
		for _, e := range env {
			if k, v, ok := strings.Cut(e, "="); ok {
				envMap[k] = v
			}
		}
	}
	overlay(imageEnv)
	overlay(userEnv)
	for _, dev := range devices {
		if !domain.IsCDIDevice(dev.HostPath) {
			continue
		}
		sp, cdiDev, err := cdi.Resolve(cdiDirs, dev.HostPath)
		if err != nil {
			return nil, err
		}
		overlay(sp.ContainerEdits.Env)
		overlay(cdiDev.ContainerEdits.Env)
	}
	env := make([]string, 0, len(envMap))
	for k, v := range envMap {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	return env, nil
}

// Delete removes the container and its associated snapshot, reaping any
// remaining task first. Idempotent when the container does not exist.
func (r *Runtime) Delete(ctx context.Context, id string) error {
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("load container %s: %w", id, err)
	}

	if task, err := container.Task(ctx, nil); err == nil {
		// Both RPCs are bounded: a wedged Kata guest would hold them until
		// the caller gives up. deleteTask kills the VMM if the shim can't.
		cleanupCtx := namespaces.WithNamespace(context.Background(), r.namespace)
		if err := killTask(cleanupCtx, task, syscall.SIGKILL); err != nil && !errdefs.IsNotFound(err) {
			log.Warn("SIGKILL before delete failed, deleting the task anyway", "id", id, "err", err)
		}
		if err := deleteTask(cleanupCtx, task, r.hostKiller(id)); err != nil {
			return fmt.Errorf("delete task %s: %w", id, err)
		}
	}

	return container.Delete(ctx, client.WithSnapshotCleanup)
}

// Exec runs a command inside the running container's task and captures output.
func (r *Runtime) Exec(ctx context.Context, id string, cmd []string) (*domain.ExecResult, error) {
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load container %s: %w", id, err)
	}

	task, err := container.Task(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("get task %s: %w", id, err)
	}

	var stdout, stderr bytes.Buffer

	spec, err := container.Spec(ctx)
	if err != nil {
		return nil, fmt.Errorf("get spec %s: %w", id, err)
	}

	pspec := *spec.Process // struct copy to avoid mutating shared spec
	pspec.Args = cmd

	execID := fmt.Sprintf("%s-exec-%s", id, nxid.New())
	proc, err := task.Exec(ctx, execID, &pspec,
		cio.NewCreator(cio.WithFIFODir(os.TempDir()), cio.WithStreams(nil, &stdout, &stderr)),
	)
	if err != nil {
		return nil, fmt.Errorf("exec in %s: %w", id, err)
	}

	if err := proc.Start(ctx); err != nil {
		return nil, fmt.Errorf("start exec %s: %w", id, err)
	}

	ch, err := proc.Wait(ctx)
	if err != nil {
		return nil, fmt.Errorf("wait exec %s: %w", id, err)
	}
	status := <-ch

	// Wait for I/O copy goroutines to finish draining FIFO buffers
	// before reading stdout/stderr. proc.Wait() returns when the
	// process exits, but cio.copyIO goroutines may still be writing.
	proc.IO().Wait()

	proc.Delete(ctx) //nolint:errcheck // best-effort cleanup

	return &domain.ExecResult{
		ExitCode: int(status.ExitCode()),
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

// execCleanupTimeout bounds killing and deleting an exec process.
const execCleanupTimeout = 10 * time.Second

// ExecStream runs a command inside the running container's task and streams
// output to the provided writers. Returns the exit code when the process exits.
func (r *Runtime) ExecStream(ctx context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error) {
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return -1, fmt.Errorf("load container %s: %w", id, err)
	}

	task, err := container.Task(ctx, nil)
	if err != nil {
		return -1, fmt.Errorf("get task %s: %w", id, err)
	}

	spec, err := container.Spec(ctx)
	if err != nil {
		return -1, fmt.Errorf("get spec %s: %w", id, err)
	}

	pspec := *spec.Process
	pspec.Args = cmd

	execID := fmt.Sprintf("%s-exec-%s", id, nxid.New())
	proc, err := task.Exec(ctx, execID, &pspec,
		cio.NewCreator(cio.WithFIFODir(os.TempDir()), cio.WithStreams(nil, stdout, stderr)),
	)
	if err != nil {
		return -1, fmt.Errorf("exec in %s: %w", id, err)
	}

	// remove deletes the process. With kill set it may still run, even if Start
	// failed, because ctx can end while it is being started.
	remove := func(kill bool) {
		cleanupCtx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), r.namespace), execCleanupTimeout)
		defer cancel()
		if kill {
			proc.Kill(cleanupCtx, syscall.SIGKILL) //nolint:errcheck // best-effort kill
		}
		if ioHandle := proc.IO(); ioHandle != nil {
			ioHandle.Wait()
		}
		proc.Delete(cleanupCtx, client.WithProcessKill) //nolint:errcheck // best-effort cleanup
	}

	if err := proc.Start(ctx); err != nil {
		remove(true)
		return -1, fmt.Errorf("start exec %s: %w", id, err)
	}

	ch, err := proc.Wait(ctx)
	if err != nil {
		remove(true)
		return -1, fmt.Errorf("wait exec %s: %w", id, err)
	}

	select {
	case status := <-ch:
		code, _, err := status.Result()
		if err != nil { // the wait failed, also when ctx ended: there is no exit code
			remove(true)
			if ctx.Err() != nil {
				return -1, ctx.Err()
			}
			return -1, fmt.Errorf("wait exec %s: %w", id, err)
		}
		remove(false)
		return int(code), nil
	case <-ctx.Done():
		remove(true)
		return -1, ctx.Err()
	}
}

// ExecConsole creates an interactive TTY exec session and returns a handle
// for bidirectional I/O. The caller is responsible for calling Close.
func (r *Runtime) ExecConsole(ctx context.Context, id string, cmd []string, cols, rows uint16) (*domain.ConsoleSession, error) {
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load container %s: %w", id, err)
	}

	task, err := container.Task(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("get task %s: %w", id, err)
	}

	spec, err := container.Spec(ctx)
	if err != nil {
		return nil, fmt.Errorf("get spec %s: %w", id, err)
	}

	pspec := *spec.Process
	pspec.Args = cmd
	pspec.Terminal = true
	pspec.ConsoleSize = &specs.Box{
		Height: uint(rows),
		Width:  uint(cols),
	}

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()

	execID := fmt.Sprintf("%s-tty-%s", id, nxid.New())
	proc, err := task.Exec(ctx, execID, &pspec,
		cio.NewCreator(cio.WithFIFODir(os.TempDir()), cio.WithStreams(stdinR, stdoutW, nil), cio.WithTerminal),
	)
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		return nil, fmt.Errorf("exec console in %s: %w", id, err)
	}

	if err := proc.Start(ctx); err != nil {
		proc.Delete(ctx) //nolint:errcheck
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		return nil, fmt.Errorf("start console exec %s: %w", id, err)
	}

	// Build a namespace-aware context that outlives the request for cleanup.
	cleanupCtx := namespaces.WithNamespace(context.Background(), r.namespace)

	return &domain.ConsoleSession{
		Stdin:  stdinW,
		Stdout: stdoutR,
		Wait: func() (int, error) {
			ch, err := proc.Wait(cleanupCtx)
			if err != nil {
				return -1, err
			}
			status := <-ch
			stdoutW.Close() // signal EOF to reader
			return int(status.ExitCode()), nil
		},
		Resize: func(rctx context.Context, w, h uint32) error {
			return proc.Resize(rctx, w, h)
		},
		Close: func() {
			proc.Kill(cleanupCtx, syscall.SIGKILL) //nolint:errcheck
			proc.Delete(cleanupCtx)                //nolint:errcheck
			stdinR.Close()
			stdinW.Close()
			stdoutR.Close()
			stdoutW.Close()
		},
	}, nil
}

// ExportImage writes the OCI image as a tar stream to w.
// The image must already be pulled (via Create). Content blobs are protected
// from GC by the image record's reference labels as long as
// discard_unpacked_layers is false (the default).
func (r *Runtime) ExportImage(ctx context.Context, imageRef string, w io.Writer) error {
	ctx = r.nsCtx(ctx)

	imgSvc := r.client.ImageService()
	img, err := r.client.GetImage(ctx, imageRef)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return fmt.Errorf("image %s: %w", imageRef, domain.ErrNotFound)
		}
		return fmt.Errorf("get image %s: %w", imageRef, err)
	}

	return r.client.Export(ctx, w,
		archive.WithImage(imgSvc, img.Name()),
		archive.WithPlatform(platforms.DefaultStrict()),
	)
}

// ImportImage reads an OCI image tar stream from reader and returns the image
// reference. A temporary lease protects the imported content from GC.
func (r *Runtime) ImportImage(ctx context.Context, reader io.Reader) (string, error) {
	ctx = r.nsCtx(ctx)

	// Create a lease to protect imported content from GC until the caller
	// has a chance to create a container referencing the image.
	ls := r.client.LeasesService()
	lease, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(10*time.Minute))
	if err != nil {
		return "", fmt.Errorf("create import lease: %w", err)
	}
	// Intentionally NOT deleting the lease immediately — it expires after
	// 10 minutes, giving the caller time to create a container.

	leasedCtx := leases.WithLease(ctx, lease.ID)

	imgs, err := r.client.Import(leasedCtx, reader,
		client.WithSkipMissing(),
		client.WithImportPlatform(platforms.DefaultStrict()),
	)
	if err != nil {
		ls.Delete(ctx, lease) //nolint:errcheck
		return "", fmt.Errorf("import image: %w", err)
	}
	if len(imgs) == 0 {
		ls.Delete(ctx, lease) //nolint:errcheck
		return "", fmt.Errorf("import returned no images")
	}
	return imgs[0].Name, nil
}

// TaskRunning reports whether container id currently has a live containerd
// task: running, or frozen by Pause. Missing containers or tasks return
// (false, nil).
func (r *Runtime) TaskRunning(ctx context.Context, id string) (bool, error) {
	ctx = r.nsCtx(ctx)
	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("load container %s: %w", id, err)
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get task %s: %w", id, err)
	}
	status, err := task.Status(ctx)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("task status %s: %w", id, err)
	}
	switch status.Status {
	case client.Running, client.Paused, client.Pausing:
		return true, nil
	}
	return false, nil
}

// Pause freezes container id's task in place: through the cgroup freezer for
// runc, through the shim for Kata. Memory and state are kept.
func (r *Runtime) Pause(ctx context.Context, id string) error {
	task, err := r.loadTask(ctx, id)
	if err != nil {
		return err
	}
	if err := task.Pause(ctx); err != nil {
		return fmt.Errorf("pause task %s: %w", id, err)
	}
	return nil
}

// Resume thaws container id's paused task.
func (r *Runtime) Resume(ctx context.Context, id string) error {
	task, err := r.loadTask(ctx, id)
	if err != nil {
		return err
	}
	if err := task.Resume(ctx); err != nil {
		return fmt.Errorf("resume task %s: %w", id, err)
	}
	return nil
}

// loadTask returns container id's task, in r's namespace.
func (r *Runtime) loadTask(ctx context.Context, id string) (client.Task, error) {
	ctx = r.nsCtx(ctx)
	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load container %s: %w", id, err)
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("get task %s: %w", id, err)
	}
	return task, nil
}

// Client returns the containerd client (isolated backend wiring).
func (r *Runtime) Client() *client.Client { return r.client }

// Namespace returns the containerd namespace.
func (r *Runtime) Namespace() string { return r.namespace }

// Snapshotter returns the snapshotter name.
func (r *Runtime) Snapshotter() string { return r.snapshotter }
