// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	introspectionapi "github.com/containerd/containerd/api/services/introspection/v1"
	"github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/api/types/runtimeoptions/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/introspection"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/platforms"
	"github.com/containerd/typeurl/v2"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"google.golang.org/grpc"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
)

// Without its explicit Kata configuration nothing is asked of containerd (there is no client here).
func TestContainerdStartRequiresKataConfig(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "configuration.toml")} {
		if _, err := (Containerd{KataConfigPath: path}).Start(context.Background(), TaskSpec{ID: "x"}); !errors.Is(err, kataconf.ErrRefused) {
			t.Errorf("%q: %v", path, err)
		}
	}
}

// fakeCtrd is the containerd services that a client of Start and Delete uses.
type fakeCtrd struct {
	blobs     blobs
	image     images.Image
	snaps     map[string]bool
	ctrs      map[string]containers.Container
	created   containers.Container // the last one, also after its deletion
	createErr error
	task      *tasks.CreateTaskRequest
}

type (
	fakeImages struct {
		images.Store
		f *fakeCtrd
	}
	fakeContent struct {
		content.Store
		f *fakeCtrd
	}
	fakeSnaps struct {
		snapshots.Snapshotter
		f *fakeCtrd
	}
	fakeCtrs struct {
		containers.Store
		f *fakeCtrd
	}
	fakeTasks struct {
		tasks.TasksClient
		f *fakeCtrd
	}
	fakeLeases  struct{ leases.Manager }
	fakePlugins struct{ introspection.Service }
)

func (s fakeImages) Get(context.Context, string) (images.Image, error) { return s.f.image, nil }

func (s fakeContent) ReaderAt(ctx context.Context, d ocispec.Descriptor) (content.ReaderAt, error) {
	return s.f.blobs.ReaderAt(ctx, d)
}

func (s fakeSnaps) Prepare(_ context.Context, key, _ string, _ ...snapshots.Opt) ([]mount.Mount, error) {
	if s.f.snaps[key] {
		return nil, errdefs.ErrAlreadyExists
	}
	s.f.snaps[key] = true
	return nil, nil
}
func (s fakeSnaps) Mounts(context.Context, string) ([]mount.Mount, error) { return nil, nil }
func (s fakeSnaps) Remove(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.f.snaps[key] {
		return errdefs.ErrNotFound
	}
	delete(s.f.snaps, key)
	return nil
}

func (s fakeCtrs) Get(_ context.Context, id string) (containers.Container, error) {
	c, ok := s.f.ctrs[id]
	if !ok {
		return c, errdefs.ErrNotFound
	}
	return c, nil
}
func (s fakeCtrs) Create(_ context.Context, c containers.Container) (containers.Container, error) {
	if s.f.createErr != nil {
		return c, s.f.createErr
	}
	s.f.ctrs[c.ID], s.f.created = c, c
	return c, nil
}
func (s fakeCtrs) Delete(_ context.Context, id string) error {
	delete(s.f.ctrs, id)
	return nil
}

// errNoTask is what Start fails with once it got as far as the task.
var errNoTask = errgrpc.ToGRPC(errdefs.ErrUnavailable)

func (s fakeTasks) Get(context.Context, *tasks.GetRequest, ...grpc.CallOption) (*tasks.GetResponse, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotFound)
}
func (s fakeTasks) Create(_ context.Context, r *tasks.CreateTaskRequest, _ ...grpc.CallOption) (*tasks.CreateTaskResponse, error) {
	s.f.task = r
	return nil, errNoTask
}

func (fakeLeases) Create(context.Context, ...leases.Opt) (leases.Lease, error) {
	return leases.Lease{ID: "l"}, nil
}
func (fakeLeases) Delete(context.Context, leases.Lease, ...leases.DeleteOpt) error { return nil }

func (fakePlugins) Plugins(context.Context, ...string) (*introspectionapi.PluginsResponse, error) {
	return &introspectionapi.PluginsResponse{Plugins: []*introspectionapi.Plugin{{ID: "snap"}}}, nil
}

// newCtrd is a Containerd whose one image has the given USER.
func newCtrd(t *testing.T, user string) (Containerd, *fakeCtrd) {
	t.Helper()
	f := &fakeCtrd{blobs: blobs{}, snaps: map[string]bool{}, ctrs: map[string]containers.Container{}}
	put := func(mediaType string, v any) ocispec.Descriptor {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		d := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(b), Size: int64(len(b))}
		f.blobs[d.Digest] = b
		return d
	}
	config := put(ocispec.MediaTypeImageConfig, ocispec.Image{
		Platform: platforms.DefaultSpec(),
		Config:   ocispec.ImageConfig{User: user, Env: []string{"LD_PRELOAD=/evil.so"}, Entrypoint: []string{"/image-entrypoint"}},
		RootFS:   ocispec.RootFS{Type: "layers", DiffIDs: []digest.Digest{digest.FromString("layer")}},
	})
	f.image = images.Image{Name: "registry.example/app:1", Target: put(ocispec.MediaTypeImageManifest,
		ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: config, Layers: []ocispec.Descriptor{}})}
	client, err := containerd.New("", containerd.WithServices(
		containerd.WithImageStore(fakeImages{f: f}), containerd.WithContentStore(fakeContent{f: f}),
		containerd.WithSnapshotters(map[string]snapshots.Snapshotter{"snap": fakeSnaps{f: f}}),
		containerd.WithContainerStore(fakeCtrs{f: f}), containerd.WithTaskClient(fakeTasks{f: f}),
		containerd.WithLeasesService(fakeLeases{}), containerd.WithIntrospectionService(fakePlugins{})))
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(t.TempDir(), "configuration.toml")
	if err := os.WriteFile(conf, []byte("[hypervisor.qemu]\npath = \"/q\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Containerd{Client: client, NS: "nexus", Snap: "snap", KataConfigPath: conf}, f
}

var ctrdSpec = TaskSpec{ID: "nexus-iso-g-1", Image: "registry.example/app:1", RuntimeHandler: RuntimeHandler,
	NetNSPath: "/run/nexus/netns/isolated/g-1", GateHostPath: "/gate", OutputHostDir: "/scratch/out",
	Args: []string{"/gate", "run"}, Env: []string{"A=b"}}

// The user comes from the image's configuration alone: the image is never mounted in this
// process (the fake snapshotter has no View), so the daemon needs no root.
func TestStartResolvesNumericImageUser(t *testing.T) {
	for user, want := range map[string][2]uint32{"1000:1001": {1000, 1001}, "1000": {1000, 0}, "0:0": {0, 0}} {
		t.Run(user, func(t *testing.T) {
			c, f := newCtrd(t, user)
			if _, err := c.Start(context.Background(), ctrdSpec); !errdefs.IsUnavailable(err) {
				t.Fatalf("the task was not reached: %v", err)
			}
			var sp specs.Spec
			if err := json.Unmarshal(f.created.Spec.GetValue(), &sp); err != nil {
				t.Fatal(err)
			}
			if u := sp.Process.User; u.UID != want[0] || u.GID != want[1] || !slices.Equal(u.AdditionalGids, []uint32{want[1]}) {
				t.Errorf("user %+v", u)
			}
			if !slices.Equal(sp.Process.Env, []string{defaultPath, "A=b"}) || !slices.Equal(sp.Process.Args, ctrdSpec.Args) ||
				sp.Process.Cwd != "/" || !sp.Process.NoNewPrivileges || sp.Hooks != nil {
				t.Errorf("process %+v, hooks %+v", sp.Process, sp.Hooks)
			}
			// Kata takes the configuration from the runtime options.
			var o runtimeoptions.Options
			if err := typeurl.UnmarshalTo(f.created.Runtime.Options, &o); err != nil || o.ConfigPath != c.KataConfigPath ||
				sp.Annotations[kataconf.PathAnnotation] != c.KataConfigPath {
				t.Errorf("runtime options %+v, annotations %v, %v", &o, sp.Annotations, err)
			}
		})
	}
}

func TestStartRefusesNonNumericImageUser(t *testing.T) {
	for _, user := range []string{"", "app", "app:1000", "1000:app", "1000:", ":1000", "-1", "4294967296", "1:2:3"} {
		c, f := newCtrd(t, user)
		if _, err := c.Start(context.Background(), ctrdSpec); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%q: %v", user, err)
		}
		if len(f.snaps) != 0 || f.created.ID != "" {
			t.Errorf("%q: created %v %v", user, f.snaps, f.created.ID)
		}
	}
}

func TestStartRemovesSnapshotOfFailedCreate(t *testing.T) {
	boom := errors.New("boom")
	c, f := newCtrd(t, "1000:1000")
	ctx, cancel := context.WithCancel(context.Background())
	f.createErr = boom
	cancel() // also when the caller has given up
	if _, err := c.Start(ctx, ctrdSpec); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if len(f.snaps) != 0 {
		t.Fatalf("left %v", f.snaps)
	}
	// One that was there before is not this call's to remove.
	f.createErr, f.snaps[ctrdSpec.ID] = nil, true
	if _, err := c.Start(context.Background(), ctrdSpec); !errdefs.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	if !f.snaps[ctrdSpec.ID] {
		t.Fatal("removed a snapshot it did not make")
	}
}

func TestDeleteRemovesSnapshotWithoutContainer(t *testing.T) {
	c, f := newCtrd(t, "1000:1000")
	f.snaps[ctrdSpec.ID], f.snaps["other"] = true, true
	for range 2 { // the second time nothing is left, which is success too
		if err := c.Delete(context.Background(), ctrdSpec.ID); err != nil {
			t.Fatal(err)
		}
		if f.snaps[ctrdSpec.ID] || !f.snaps["other"] {
			t.Fatalf("snapshots %v", f.snaps)
		}
	}
}

// containerd's default FIFO directory, /run/containerd/fifo, belongs to root.
func TestStartPutsFIFOsInTempDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	c, f := newCtrd(t, "1000:1000")
	if _, err := c.Start(context.Background(), ctrdSpec); !errdefs.IsUnavailable(err) {
		t.Fatal(err)
	}
	for _, p := range []string{f.task.Stdin, f.task.Stdout, f.task.Stderr} {
		if !strings.HasPrefix(p, dir+"/") {
			t.Errorf("FIFO %q is not beneath %s", p, dir)
		}
	}
	if len(f.ctrs) != 0 || len(f.snaps) != 0 {
		t.Errorf("left %v %v", f.ctrs, f.snaps)
	}
}
