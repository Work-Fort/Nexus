// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/containerd/containerd/api/types/runtimeoptions/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
)

const defaultPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Containerd starts isolated sandboxes through the wrapped Kata handler.
type Containerd struct {
	Client  *containerd.Client
	NS      string
	Snap    string
	TaskDir string // default /run/containerd/io.containerd.runtime.v2.task
	// KataConfigPath is the explicit QEMU-only Kata configuration of every sandbox. Start refuses
	// without it: Kata would silently use a default file.
	KataConfigPath string
}

func (c Containerd) Namespace() string   { return c.NS }
func (c Containerd) Snapshotter() string { return c.Snap }

type ctrTask struct {
	task   containerd.Task
	status <-chan containerd.ExitStatus
	stdin  io.WriteCloser
	stdout io.Reader
	pidf   string
	digest string

	pipes     []io.Closer // both ends of stdin and stdout
	closeOnce sync.Once
	closeErr  error
}

// Close closes both ends of the stdin and stdout pipes, unblocking the drain and
// the stream copiers.
func (t *ctrTask) Close() error {
	t.closeOnce.Do(func() { t.closeErr = closeAll(t.pipes) })
	return t.closeErr
}

func closeAll(cs []io.Closer) error {
	var errs []error
	for _, c := range cs {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

func (t *ctrTask) Stdin() io.WriteCloser { return t.stdin }
func (t *ctrTask) Stdout() io.Reader     { return t.stdout }
func (t *ctrTask) ShimPIDFile() string   { return t.pidf }

// ResolvedImageDigest is the host-verified platform-specific manifest digest the task runs.
func (t *ctrTask) ResolvedImageDigest() string { return t.digest }
func (t *ctrTask) Kill(ctx context.Context) error {
	err := t.task.Kill(ctx, syscall.SIGKILL)
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}
func (t *ctrTask) Wait(ctx context.Context) (int, error) {
	select {
	case st := <-t.status:
		code, _, err := st.Result()
		return int(code), err
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

// Start creates the container (image must already be present, pinned by digest),
// with no CNI, the gate as argv, the gate binary read-only and one writable output dir.
func (c Containerd) Start(ctx context.Context, s TaskSpec) (Task, error) {
	if err := kataconf.RequireQEMU(c.KataConfigPath); err != nil {
		return nil, err
	}
	ctx = namespaces.WithNamespace(ctx, c.NS)
	img, err := c.Client.GetImage(ctx, s.Image)
	if err != nil {
		return nil, fmt.Errorf("image %s: %w", s.Image, err)
	}
	cfg, err := img.Config(ctx)
	if err != nil {
		return nil, fmt.Errorf("image %s config: %w", s.Image, err)
	}
	config := cfg.Digest.String()
	resolved, err := resolveImageDigest(ctx, c.Client.ContentStore(), s.Image, img.Target(), img.Platform(), config)
	if err != nil {
		return nil, err
	}
	ctr, err := c.Client.NewContainer(ctx, s.ID,
		containerd.WithImage(img),
		containerd.WithSnapshotter(c.Snap),
		containerd.WithNewSnapshot(s.ID, img),
		containerd.WithRuntime(s.RuntimeHandler, &runtimeoptions.Options{ConfigPath: c.KataConfigPath}),
		containerd.WithContainerLabels(s.Labels),
		containerd.WithNewSpec(
			oci.WithImageConfig(img),
			oci.WithProcessArgs(s.Args...),
			oci.WithProcessCwd("/"),
			oci.WithNoNewPrivileges,
			oci.WithLinuxNamespace(specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: s.NetNSPath}),
			oci.WithMounts([]specs.Mount{
				{Destination: GateGuestPath, Type: "bind", Source: s.GateHostPath, Options: []string{"rbind", "ro", "nosuid", "nodev"}},
				{Destination: OutputGuestPath, Type: "bind", Source: s.OutputHostDir, Options: []string{"rbind", "rw", "nosuid", "nodev", "noexec"}},
			}),
			func(_ context.Context, _ oci.Client, _ *containers.Container, sp *oci.Spec) error {
				sp.Hooks = nil // never run image or user hooks
				// The isolated shim reads the path here, and refuses to start without it.
				sp.Annotations = map[string]string{kataconf.PathAnnotation: c.KataConfigPath}
				// A clean environment: never inherit the image's proxy, preload or
				// other variables from WithImageConfig.
				sp.Process.Env = append([]string{defaultPath}, s.Env...)
				return nil
			},
		),
	)
	if err != nil {
		return nil, err
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	fail := func(task containerd.Task, err error) (Task, error) {
		if task != nil {
			_, _ = task.Delete(ctx, containerd.WithProcessKill)
		}
		_ = ctr.Delete(ctx, containerd.WithSnapshotCleanup)
		_ = closeAll([]io.Closer{inW, inR, outW, outR})
		return nil, err
	}
	task, err := ctr.NewTask(ctx, cio.NewCreator(cio.WithStreams(inR, outW, io.Discard)))
	if err != nil {
		return fail(nil, err)
	}
	// The exit status must outlive Launch's (possibly bounded) context.
	status, err := task.Wait(context.WithoutCancel(ctx))
	if err != nil {
		return fail(task, err)
	}
	if err := task.Start(ctx); err != nil {
		return fail(task, err)
	}
	return &ctrTask{task: task, status: status, stdin: inW, stdout: outR, pidf: c.ShimPIDFile(s.ID), digest: resolved,
		pipes: []io.Closer{inW, inR, outW, outR}}, nil
}

// ShimPIDFile is <TaskDir>/<namespace>/<id>/shim.pid.
func (c Containerd) ShimPIDFile(id string) string {
	dir := c.TaskDir
	if dir == "" {
		dir = "/run/containerd/io.containerd.runtime.v2.task"
	}
	return filepath.Join(dir, c.NS, id, "shim.pid")
}

// Delete kills and deletes the task, the container and its snapshot. NotFound is success.
func (c Containerd) Delete(ctx context.Context, id string) error {
	ctx = namespaces.WithNamespace(ctx, c.NS)
	ctr, err := c.Client.LoadContainer(ctx, id)
	if errdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if t, err := ctr.Task(ctx, nil); err == nil {
		if _, err := t.Delete(ctx, containerd.WithProcessKill); err != nil && !errdefs.IsNotFound(err) {
			return err
		}
	} else if !errdefs.IsNotFound(err) {
		return err
	}
	if err := ctr.Delete(ctx, containerd.WithSnapshotCleanup); err != nil && !errdefs.IsNotFound(err) {
		return err
	}
	return nil
}

// ListIsolated lists containers labeled nexus.isolated=true.
func (c Containerd) ListIsolated(ctx context.Context) ([]IsolatedContainer, error) {
	ctx = namespaces.WithNamespace(ctx, c.NS)
	ctrs, err := c.Client.Containers(ctx, fmt.Sprintf(`labels."%s"==true`, LabelIsolated))
	if err != nil {
		return nil, err
	}
	out := make([]IsolatedContainer, 0, len(ctrs))
	for _, ct := range ctrs {
		labels, err := ct.Labels(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, IsolatedContainer{ID: ct.ID(), Labels: labels})
	}
	return out, nil
}
