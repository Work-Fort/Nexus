// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	introspectionapi "github.com/containerd/containerd/api/services/introspection/v1"
	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/introspection"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/typeurl/v2"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// The fakes below back a real containerd client, so Start runs as it does
// against a daemon. Unimplemented methods panic.

type fakeContainers struct {
	containers.Store
	record          *containers.Container
	createErr       error
	deleted         bool
	onDelete        func()
	createCtx       context.Context
	createErrAtCall error // the create context's error when Create ran
}

func (f *fakeContainers) Get(context.Context, string) (containers.Container, error) {
	if f.record == nil {
		return containers.Container{}, errdefs.ErrNotFound
	}
	return *f.record, nil
}

func (f *fakeContainers) Delete(ctx context.Context, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.record, f.deleted = nil, true
	if f.onDelete != nil {
		f.onDelete()
	}
	return nil
}

func (f *fakeContainers) Create(ctx context.Context, c containers.Container) (containers.Container, error) {
	f.createCtx, f.createErrAtCall = ctx, ctx.Err()
	if f.createErr != nil {
		return containers.Container{}, f.createErr
	}
	f.record = &c
	return c, nil
}

type fakeLeases struct {
	leases.Manager
	resources []string
	deleted   bool
}

func (f *fakeLeases) Create(context.Context, ...leases.Opt) (leases.Lease, error) {
	return leases.Lease{ID: "lease-1"}, nil
}

func (f *fakeLeases) Delete(context.Context, leases.Lease, ...leases.DeleteOpt) error {
	f.deleted = true
	return nil
}

func (f *fakeLeases) AddResource(_ context.Context, _ leases.Lease, r leases.Resource) error {
	f.resources = append(f.resources, r.ID)
	return nil
}

type fakeImages struct {
	images.Store
	target ocispec.Descriptor
}

func (f fakeImages) Get(_ context.Context, name string) (images.Image, error) {
	return images.Image{Name: name, Target: f.target}, nil
}

type fakeContent struct {
	content.Store
	blobs map[digest.Digest][]byte
}

type blobReader struct{ *bytes.Reader }

func (blobReader) Close() error { return nil }

func (f fakeContent) ReaderAt(_ context.Context, d ocispec.Descriptor) (content.ReaderAt, error) {
	b, ok := f.blobs[d.Digest]
	if !ok {
		return nil, errdefs.ErrNotFound
	}
	return blobReader{bytes.NewReader(b)}, nil
}

func (f fakeContent) Update(_ context.Context, info content.Info, _ ...string) (content.Info, error) {
	return info, nil
}

func (f fakeContent) add(t *testing.T, mediaType string, v any) ocispec.Descriptor {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	d := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(b), Size: int64(len(b))}
	f.blobs[d.Digest] = b
	return d
}

type fakeSnapshotter struct {
	snapshots.Snapshotter
	stats    []string
	missing  map[string]bool // keys that don't exist until prepared
	prepared []string
	removed  []string
	mounts   []mount.Mount
}

func (f *fakeSnapshotter) Remove(_ context.Context, key string) error {
	f.removed = append(f.removed, key)
	return nil
}

func (f *fakeSnapshotter) Prepare(_ context.Context, key, _ string, _ ...snapshots.Opt) ([]mount.Mount, error) {
	f.prepared = append(f.prepared, key)
	delete(f.missing, key)
	return nil, nil
}

func (f *fakeSnapshotter) Stat(_ context.Context, key string) (snapshots.Info, error) {
	f.stats = append(f.stats, key)
	if f.missing[key] {
		return snapshots.Info{}, errdefs.ErrNotFound
	}
	return snapshots.Info{Name: key}, nil
}

func (f *fakeSnapshotter) Mounts(context.Context, string) ([]mount.Mount, error) {
	return f.mounts, nil
}

// fakeIntrospection lists the snapshotters, for that and for the capability
// lookup for a new snapshot.
type fakeIntrospection struct {
	introspection.Service
	snapshotters map[string]snapshots.Snapshotter
}

func (f fakeIntrospection) Plugins(context.Context, ...string) (*introspectionapi.PluginsResponse, error) {
	resp := &introspectionapi.PluginsResponse{Plugins: []*introspectionapi.Plugin{
		{ID: "broken", InitErr: &rpcstatus.Status{Message: "skipped"}},
	}}
	for name := range f.snapshotters {
		resp.Plugins = append(resp.Plugins, &introspectionapi.Plugin{ID: name})
	}
	return resp, nil
}

type fakeTasks struct {
	tasks.TasksClient
	created  bool
	startErr error
	killed   bool
	deleted  bool

	// shim, if set, plays the shim's part in the named call ("create" or
	// "start") for a task with the given stdout.
	shim         func(call, stdout string) error
	stdouts      []string // of each created task
	stuckRunning bool     // the task reports running even once killed
	deletes      int
}

func (f *fakeTasks) runShim(call string) error {
	if f.shim == nil {
		return nil
	}
	return f.shim(call, f.stdouts[len(f.stdouts)-1])
}

func (f *fakeTasks) Get(context.Context, *tasks.GetRequest, ...grpc.CallOption) (*tasks.GetResponse, error) {
	if !f.created || f.deleted {
		return nil, errgrpc.ToGRPC(errdefs.ErrNotFound)
	}
	// As with runc, a created task has a process and must be killed first.
	status := tasktypes.Status_CREATED
	if f.killed {
		status = tasktypes.Status_STOPPED
	}
	if f.stuckRunning {
		status = tasktypes.Status_RUNNING
	}
	return &tasks.GetResponse{Process: &tasktypes.Process{Pid: 1, Status: status}}, nil
}

func (f *fakeTasks) Create(_ context.Context, req *tasks.CreateTaskRequest, _ ...grpc.CallOption) (*tasks.CreateTaskResponse, error) {
	if f.created && !f.deleted {
		return nil, errgrpc.ToGRPC(errdefs.ErrAlreadyExists)
	}
	f.stdouts = append(f.stdouts, req.Stdout)
	if err := f.runShim("create"); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	f.created, f.killed, f.deleted = true, false, false
	return &tasks.CreateTaskResponse{Pid: 1}, nil
}

func (f *fakeTasks) Start(context.Context, *tasks.StartRequest, ...grpc.CallOption) (*tasks.StartResponse, error) {
	if f.startErr != nil {
		return nil, errgrpc.ToGRPC(f.startErr)
	}
	if err := f.runShim("start"); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	return &tasks.StartResponse{Pid: 1}, nil
}

func (f *fakeTasks) Kill(context.Context, *tasks.KillRequest, ...grpc.CallOption) (*emptypb.Empty, error) {
	f.killed = true
	return &emptypb.Empty{}, nil
}

func (f *fakeTasks) Wait(context.Context, *tasks.WaitRequest, ...grpc.CallOption) (*tasks.WaitResponse, error) {
	return &tasks.WaitResponse{}, nil
}

func (f *fakeTasks) Delete(context.Context, *tasks.DeleteTaskRequest, ...grpc.CallOption) (*tasks.DeleteResponse, error) {
	f.deleted = true
	f.deletes++
	return &tasks.DeleteResponse{}, nil
}

type recreateEnv struct {
	runtime    *Runtime
	containers *fakeContainers
	leases     *fakeLeases
	snapshots  *fakeSnapshotter
	tasks      *fakeTasks
	content    fakeContent
	config     ocispec.Descriptor
}

func newRecreateEnv(t *testing.T) recreateEnv {
	t.Helper()
	fake := &fakeSnapshotter{}
	e := newRuntimeEnv(t, map[string]snapshots.Snapshotter{"btrfs": fake})
	e.snapshots = fake
	return e
}

// newRuntimeEnv is newRecreateEnv on the given snapshotters.
func newRuntimeEnv(t *testing.T, snapshotters map[string]snapshots.Snapshotter) recreateEnv {
	t.Helper()
	store := fakeContent{blobs: map[digest.Digest][]byte{}}
	config := store.add(t, ocispec.MediaTypeImageConfig, ocispec.Image{
		Config: ocispec.ImageConfig{Env: []string{"PATH=/bin"}},
	})
	manifest := store.add(t, ocispec.MediaTypeImageManifest, ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest, Config: config,
	})
	spec, err := typeurl.MarshalAny(&specs.Spec{Process: &specs.Process{Env: []string{"PATH=/bin", "STALE=1"}}})
	if err != nil {
		t.Fatal(err)
	}
	e := recreateEnv{
		containers: &fakeContainers{record: &containers.Container{
			ID: "vm1", Image: "img", Snapshotter: "btrfs", SnapshotKey: "custom-key",
			Runtime: containers.RuntimeInfo{Name: "io.containerd.runc.v2"}, Spec: spec,
		}},
		leases: &fakeLeases{}, tasks: &fakeTasks{},
		content: store, config: config,
	}
	c, err := client.New("", client.WithServices(
		client.WithContainerStore(e.containers),
		client.WithLeasesService(e.leases),
		client.WithImageStore(fakeImages{target: manifest}),
		client.WithContentStore(store),
		client.WithSnapshotters(snapshotters),
		client.WithTaskClient(e.tasks),
		client.WithIntrospectionService(fakeIntrospection{snapshotters: snapshotters}),
	))
	if err != nil {
		t.Fatal(err)
	}
	e.runtime = &Runtime{client: c, namespace: "test", snapshotter: "btrfs"}
	return e
}

func (e recreateEnv) env(t *testing.T) []string {
	t.Helper()
	v, err := typeurl.UnmarshalAny(e.containers.record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return v.(*specs.Spec).Process.Env
}

func TestStartRecreatesWithContainerSnapshotKey(t *testing.T) {
	e := newRecreateEnv(t)
	if err := e.runtime.Start(context.Background(), "vm1", domain.WithEnv([]string{})); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := e.containers.record.SnapshotKey; got != "custom-key" {
		t.Errorf("snapshot key = %q, want custom-key", got)
	}
	if !slices.Equal(e.leases.resources, []string{"custom-key"}) || !slices.Equal(e.snapshots.stats[:1], []string{"custom-key"}) {
		t.Errorf("leased %v, stat %v; want custom-key", e.leases.resources, e.snapshots.stats)
	}
	if !e.leases.deleted {
		t.Error("lease kept after a successful recreate")
	}
	if got := e.env(t); !slices.Equal(got, []string{"PATH=/bin"}) {
		t.Errorf("env = %v, want the image defaults only", got)
	}
}

func TestStartImageSpecErrorKeepsContainer(t *testing.T) {
	e := newRecreateEnv(t)
	delete(e.content.blobs, e.config.Digest)
	if err := e.runtime.Start(context.Background(), "vm1", domain.WithEnv([]string{})); err == nil {
		t.Fatal("Start succeeded without an image config")
	}
	if e.containers.deleted {
		t.Error("container deleted before the image spec was read")
	}
	if !e.leases.deleted {
		t.Error("lease kept although the container still exists")
	}
}

func TestStartRecreateFailureKeepsLease(t *testing.T) {
	e := newRecreateEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.containers.onDelete = cancel // the caller gives up once the delete commits
	e.containers.createErr = errors.New("boom")

	if err := e.runtime.Start(ctx, "vm1"); err == nil {
		t.Fatal("Start succeeded, want the recreate error")
	}
	if e.leases.deleted {
		t.Error("lease deleted, leaving the snapshot unprotected")
	}
	if e.containers.createErrAtCall != nil {
		t.Errorf("recreate ran with a dead context: %v", e.containers.createErrAtCall)
	}
	if ns, _ := namespaces.Namespace(e.containers.createCtx); ns != "test" {
		t.Errorf("recreate namespace = %q", ns)
	}
	if id, _ := leases.FromContext(e.containers.createCtx); id != "lease-1" {
		t.Errorf("recreate lease = %q", id)
	}
	if _, ok := e.containers.createCtx.Deadline(); !ok {
		t.Error("recreate context has no deadline")
	}
}

func TestStartFailureDeletesUnstartedTask(t *testing.T) {
	e := newRecreateEnv(t)
	e.tasks.startErr = errdefs.ErrUnknown
	if err := e.runtime.Start(context.Background(), "vm1"); err == nil {
		t.Fatal("Start succeeded, want the start error")
	}
	if !e.tasks.deleted {
		t.Error("unstarted task not deleted")
	}
}

func TestRebuildEnv(t *testing.T) {
	dir := t.TempDir()
	spec := `{"cdiVersion":"0.6.0","kind":"vendor.example/gpu",
		"containerEdits":{"env":["DRIVER=1"]},
		"devices":[{"name":"0","containerEdits":{"env":["GPU=0","USER_SET=device"]}}]}`
	if err := os.WriteFile(filepath.Join(dir, "gpu.json"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	image := []string{"PATH=/bin", "LANG=C"}
	devices := []domain.DeviceInfo{{HostPath: "vendor.example/gpu=0"}, {HostPath: "/dev/null"}}

	got, err := rebuildEnv(image, []string{}, nil, []string{dir})
	if err != nil || !slices.Equal(got, []string{"LANG=C", "PATH=/bin"}) {
		t.Errorf("no user env = %v, %v; want image defaults", got, err)
	}
	got, err = rebuildEnv(image, []string{"LANG=en", "USER_SET=user"}, devices, []string{dir})
	want := []string{"DRIVER=1", "GPU=0", "LANG=en", "PATH=/bin", "USER_SET=device"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("with devices = %v, %v; want %v", got, err, want)
	}
	if _, err := rebuildEnv(image, nil, []domain.DeviceInfo{{HostPath: "vendor.example/gpu=9"}}, []string{dir}); err == nil {
		t.Error("unknown CDI device: want an error")
	}
}
