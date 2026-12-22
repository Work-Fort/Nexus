// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	apievents "github.com/containerd/containerd/api/events"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/typeurl/v2"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	handlerRunc = "io.containerd.runc.v2"
	handlerKata = "io.containerd.kata.v2"
)

type containerInfo struct {
	ID      string
	Exists  bool
	PID     int
	Running bool
	Labels  map[string]string
}

type workloadTask interface {
	PID() int
	Wait(ctx context.Context) (uint32, time.Time, error)
	Kill(ctx context.Context, sig syscall.Signal) error
	Stop(ctx context.Context, timeout time.Duration) error
	// OOMKilled reports, once Wait has returned, whether the kernel killed a
	// process of the task for memory.
	OOMKilled() bool
}

type workloadBackend interface {
	CreateWithLabels(ctx context.Context, id, image, runtimeHandler string, labels map[string]string, opts ...domain.CreateOpt) error
	StartTask(ctx context.Context, id string, stdout, stderr io.Writer) (workloadTask, error)
	StopContainer(ctx context.Context, id string, timeout time.Duration) error
	DeleteContainer(ctx context.Context, id string) error
	ContainerInfo(ctx context.Context, id string) (containerInfo, error)
	ListContainers(ctx context.Context, labelFilter map[string]string) ([]containerInfo, error)
}

// CreateWithLabels creates a container with custom OCI spec options and labels.
func (r *Runtime) CreateWithLabels(ctx context.Context, id, image, runtimeHandler string, labels map[string]string, opts ...domain.CreateOpt) error {
	if err := r.Create(ctx, id, image, runtimeHandler, opts...); err != nil {
		return err
	}
	if len(labels) == 0 {
		return nil
	}
	nsCtx := r.nsCtx(ctx)
	c, err := r.client.LoadContainer(nsCtx, id)
	if err != nil {
		return err
	}
	_, err = c.SetLabels(nsCtx, labels)
	return err
}

func (r *Runtime) StartTask(ctx context.Context, id string, stdout, stderr io.Writer) (workloadTask, error) {
	nsCtx := r.nsCtx(ctx)
	c, err := r.client.LoadContainer(nsCtx, id)
	if err != nil {
		return nil, fmt.Errorf("load container %s: %w", id, err)
	}
	ioCreator := cio.NullIO
	if stdout != nil || stderr != nil {
		ioCreator = cio.NewCreator(cio.WithFIFODir(os.TempDir()), cio.WithStreams(nil, stdout, stderr))
	}
	// OOM events of this container, from before its task starts, so none is
	// missed; they end when the task's exit has been looked into.
	w := &exitWatcher{inspect: r.inspectExit, settle: oomSettle, oom: map[string]struct{}{}}
	// The task outlives the call that starts it: its exit wait and OOM watch
	// must not end when the caller's context does, or containerd reports the
	// exit as UnknownExitStatus (255) with "context canceled" and the real
	// exit code is lost.
	lifeCtx := context.WithoutCancel(nsCtx)
	subCtx, cancelSub := context.WithCancel(lifeCtx)
	subscribed := make(chan struct{})
	go func() {
		defer close(subscribed)
		r.watchOOM(subCtx, id, w)
	}()
	task, err := c.NewTask(nsCtx, ioCreator)
	if err != nil {
		cancelSub()
		return nil, fmt.Errorf("create task %s: %w", id, err)
	}
	ch, err := task.Wait(lifeCtx)
	if err != nil {
		cancelSub()
		_, _ = task.Delete(nsCtx, client.WithProcessKill)
		return nil, fmt.Errorf("wait task %s: %w", id, err)
	}
	if err := task.Start(nsCtx); err != nil {
		cancelSub()
		_, _ = task.Delete(nsCtx, client.WithProcessKill)
		return nil, fmt.Errorf("start task %s: %w", id, err)
	}
	t := &ctrWorkloadTask{
		ns:     r.namespace,
		id:     id,
		task:   task,
		exited: make(chan struct{}),
	}
	go func() {
		st := <-ch
		ctx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), r.namespace), exitInspectTimeout+oomSettle)
		t.status, t.oom = st, exitOOM(ctx, w, id, st.ExitCode())
		cancel()
		cancelSub()
		<-subscribed
		close(t.exited)
	}()
	return t, nil
}

// watchOOM feeds the OOM events of container id into w until ctx is canceled.
func (r *Runtime) watchOOM(ctx context.Context, id string, w *exitWatcher) {
	ch, errs := r.client.Subscribe(ctx, `topic=="/tasks/oom"`)
	for {
		select {
		case env := <-ch:
			if env == nil {
				return
			}
			if env.Namespace != r.namespace {
				continue
			}
			v, err := typeurl.UnmarshalAny(env.Event)
			if err != nil {
				continue
			}
			if e, ok := v.(*apievents.TaskOOM); ok && e.ContainerID == id {
				w.handle(ctx, e)
			}
		case <-errs:
			return
		case <-ctx.Done():
			return
		}
	}
}

// exitOOM reports whether the task of container id, which exited with code,
// was killed for memory: an OOM event w got, or the task's cgroup counting an
// OOM kill. A process other than the init process may have been killed, so any
// failed exit is looked into, as the host step supervisor does. It must run
// before the task is deleted, which removes its cgroup.
func exitOOM(ctx context.Context, w *exitWatcher, id string, code uint32) bool {
	if code == 0 {
		return false
	}
	ev := w.explain(ctx, domain.ExitEvent{ContainerID: id, ExitCode: code}, w.takeOOM(id))
	return ev.OOMKilled
}

func (r *Runtime) StopContainer(ctx context.Context, id string, timeout time.Duration) error {
	nsCtx := r.nsCtx(ctx)
	c, err := r.client.LoadContainer(nsCtx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("load container %s: %w", id, err)
	}
	task, err := c.Task(nsCtx, nil)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get task %s: %w", id, err)
	}
	ch, err := task.Wait(nsCtx)
	if err != nil {
		return fmt.Errorf("wait task %s: %w", id, err)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cleanupCtx := namespaces.WithNamespace(context.Background(), r.namespace)
	if err := task.Kill(nsCtx, syscall.SIGTERM); err == nil {
		select {
		case <-ch:
		case <-ctx.Done():
			_ = task.Kill(cleanupCtx, syscall.SIGKILL)
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
			}
		case <-time.After(timeout):
			_ = task.Kill(cleanupCtx, syscall.SIGKILL)
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
			}
		}
	}
	if _, err := task.Delete(cleanupCtx, client.WithProcessKill); err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("delete task %s: %w", id, err)
	}
	return nil
}

func (r *Runtime) DeleteContainer(ctx context.Context, id string) error {
	nsCtx := r.nsCtx(ctx)
	c, err := r.client.LoadContainer(nsCtx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("load container %s: %w", id, err)
	}
	if err := c.Delete(nsCtx, client.WithSnapshotCleanup); err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	return nil
}

func (r *Runtime) ContainerInfo(ctx context.Context, id string) (containerInfo, error) {
	nsCtx := r.nsCtx(ctx)
	c, err := r.client.LoadContainer(nsCtx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return containerInfo{ID: id, Exists: false}, nil
		}
		return containerInfo{}, fmt.Errorf("load container %s: %w", id, err)
	}
	labels, _ := c.Labels(nsCtx)
	info := containerInfo{ID: id, Exists: true, Labels: labels}
	task, err := c.Task(nsCtx, nil)
	if err == nil {
		info.PID = int(task.Pid())
		if st, err := task.Status(nsCtx); err == nil && st.Status == client.Running {
			info.Running = true
		}
	}
	return info, nil
}

func (r *Runtime) ListContainers(ctx context.Context, labelFilter map[string]string) ([]containerInfo, error) {
	nsCtx := r.nsCtx(ctx)
	var filters []string
	for k, v := range labelFilter {
		filters = append(filters, fmt.Sprintf("labels.%q==%q", k, v))
	}
	list, err := r.client.Containers(nsCtx, filters...)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	out := make([]containerInfo, 0, len(list))
	for _, c := range list {
		ci, err := r.ContainerInfo(ctx, c.ID())
		if err != nil || !ci.Exists {
			continue
		}
		out = append(out, ci)
	}
	return out, nil
}

type ctrWorkloadTask struct {
	ns   string
	id   string
	task client.Task
	// exited is closed once the task's exit has been taken from containerd
	// (only once: a second receive from its channel gets a zero status) and
	// looked into; status and oom are set before.
	exited chan struct{}
	status client.ExitStatus
	oom    bool
}

func (t *ctrWorkloadTask) PID() int { return int(t.task.Pid()) }

func (t *ctrWorkloadTask) OOMKilled() bool {
	select {
	case <-t.exited:
		return t.oom
	default:
		return false
	}
}

func (t *ctrWorkloadTask) Wait(ctx context.Context) (uint32, time.Time, error) {
	cleanupCtx := namespaces.WithNamespace(context.Background(), t.ns)
	select {
	case <-t.exited:
		if ioH := t.task.IO(); ioH != nil {
			ioH.Wait()
		}
		_, _ = t.task.Delete(cleanupCtx, client.WithProcessKill)
		st := t.status
		return st.ExitCode(), st.ExitTime(), st.Error()
	case <-ctx.Done():
		return 0, time.Now().UTC(), ctx.Err()
	}
}

func (t *ctrWorkloadTask) Kill(ctx context.Context, sig syscall.Signal) error {
	return t.task.Kill(namespaces.WithNamespace(ctx, t.ns), sig)
}

func (t *ctrWorkloadTask) Stop(ctx context.Context, timeout time.Duration) error {
	nsCtx := namespaces.WithNamespace(ctx, t.ns)
	cleanupCtx := namespaces.WithNamespace(context.Background(), t.ns)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := t.task.Kill(nsCtx, syscall.SIGTERM); err == nil {
		select {
		case <-t.exited:
		case <-ctx.Done():
			_ = t.task.Kill(cleanupCtx, syscall.SIGKILL)
			select {
			case <-t.exited:
			case <-time.After(5 * time.Second):
			}
		case <-time.After(timeout):
			_ = t.task.Kill(cleanupCtx, syscall.SIGKILL)
			select {
			case <-t.exited:
			case <-time.After(5 * time.Second):
			}
		}
	}
	if ioH := t.task.IO(); ioH != nil {
		ioH.Wait()
	}
	_, err := t.task.Delete(cleanupCtx, client.WithProcessKill)
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// WorkloadAdapter adapts containerd Runtime to domain.WorkloadRuntime.
type WorkloadAdapter struct {
	backend workloadBackend
	mu      sync.Mutex
	logs    map[string]string
	status  map[string]string
}

var _ domain.WorkloadRuntime = (*WorkloadAdapter)(nil)

// NewWorkloadAdapter constructs a containerd WorkloadRuntime adapter.
func NewWorkloadAdapter(rt *Runtime) *WorkloadAdapter {
	return &WorkloadAdapter{
		backend: rt,
		logs:    map[string]string{},
		status:  map[string]string{},
	}
}

func newWorkloadAdapterWithBackend(b workloadBackend) *WorkloadAdapter {
	return &WorkloadAdapter{
		backend: b,
		logs:    map[string]string{},
		status:  map[string]string{},
	}
}

// Kind implements domain.WorkloadRuntime.
func (*WorkloadAdapter) Kind() domain.RuntimeKind { return domain.RuntimeContainerd }

// Run creates and starts a containerd workload with enforced claims, log capture, and persisted exit records.
func (a *WorkloadAdapter) Run(ctx context.Context, spec domain.WorkloadSpec) (domain.WorkloadHandle, error) {
	if spec.Runtime != "" && spec.Runtime != domain.RuntimeContainerd {
		return nil, fmt.Errorf("containerd runtime cannot run %q workload: %w", spec.Runtime, domain.ErrValidation)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	handler := handlerRunc
	if spec.Isolation == domain.IsolationKata {
		handler = handlerKata
	}

	opts, err := createOptsFromWorkload(spec)
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(spec.Labels)+1)
	for k, v := range spec.Labels {
		labels[k] = v
	}
	labels["nexus.workload.id"] = spec.ID

	if err := a.backend.CreateWithLabels(ctx, spec.ID, spec.Image, handler, labels, opts...); err != nil {
		return nil, err
	}

	var logFile *os.File
	if spec.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o700); err != nil {
			_ = a.backend.DeleteContainer(context.Background(), spec.ID)
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		f, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			_ = a.backend.DeleteContainer(context.Background(), spec.ID)
			return nil, fmt.Errorf("open log file: %w", err)
		}
		logFile = f
	}

	stdout := combineWriters(logFile, spec.Stdout)
	stderr := combineWriters(logFile, spec.Stderr)

	task, err := a.backend.StartTask(ctx, spec.ID, stdout, stderr)
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		_ = a.backend.DeleteContainer(context.Background(), spec.ID)
		return nil, err
	}

	a.mu.Lock()
	if spec.LogPath != "" {
		a.logs[spec.ID] = spec.LogPath
	}
	if spec.StatusPath != "" {
		a.status[spec.ID] = spec.StatusPath
	}
	a.mu.Unlock()

	h := &ctrWorkloadHandle{
		id:         spec.ID,
		task:       task,
		startedAt:  time.Now().UTC(),
		statusPath: spec.StatusPath,
		stopWait:   spec.StopTimeout,
		logFile:    logFile,
		done:       make(chan struct{}),
	}
	go h.monitor()
	return h, nil
}

// Status returns the current workload status, combining live container state and persisted ExitRecord.
func (a *WorkloadAdapter) Status(ctx context.Context, id string) (domain.WorkloadStatus, error) {
	info, err := a.backend.ContainerInfo(ctx, id)
	if err != nil {
		return domain.WorkloadStatus{}, err
	}
	a.mu.Lock()
	statusPath := a.status[id]
	a.mu.Unlock()

	var exitRec *domain.ExitRecord
	if statusPath != "" {
		if rec, err := domain.ReadExitRecord(statusPath); err == nil {
			exitRec = &rec
		}
	}

	if !info.Exists {
		if exitRec == nil {
			return domain.WorkloadStatus{}, fmt.Errorf("%s: %w", id, domain.ErrWorkloadNotFound)
		}
		return domain.WorkloadStatus{
			ID:      id,
			Runtime: domain.RuntimeContainerd,
			State:   domain.WorkloadExited,
			Exit:    exitRec,
		}, nil
	}

	st := domain.WorkloadCreated
	if info.Running {
		st = domain.WorkloadRunning
	} else if exitRec != nil {
		st = domain.WorkloadExited
	}
	return domain.WorkloadStatus{
		ID:      id,
		Runtime: domain.RuntimeContainerd,
		State:   st,
		PID:     info.PID,
		Exit:    exitRec,
		Labels:  info.Labels,
	}, nil
}

// Logs reads up to maxBytes (and last tail lines when tail > 0) from the captured log file.
func (a *WorkloadAdapter) Logs(_ context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	a.mu.Lock()
	path := a.logs[id]
	a.mu.Unlock()
	if path == "" {
		return nil, fmt.Errorf("no log path recorded for %s: %w", id, domain.ErrWorkloadNotFound)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return trimLogBytes(data, tail, maxBytes), nil
}

// Stop stops a running workload container without deleting its container metadata.
func (a *WorkloadAdapter) Stop(ctx context.Context, id string, timeout time.Duration) error {
	return a.backend.StopContainer(ctx, id, timeout)
}

// Teardown stops the task, deletes the container/snapshot, and verifies removal.
func (a *WorkloadAdapter) Teardown(ctx context.Context, id string) error {
	if err := a.backend.StopContainer(ctx, id, 5*time.Second); err != nil {
		return err
	}
	if err := a.backend.DeleteContainer(ctx, id); err != nil {
		return err
	}
	info, err := a.backend.ContainerInfo(ctx, id)
	if err != nil {
		return fmt.Errorf("verify teardown %s: %w", id, err)
	}
	if info.Exists {
		return fmt.Errorf("teardown verification failed: containerd container %q still exists", id)
	}
	return nil
}

// List lists containerd workloads matching labelFilter.
func (a *WorkloadAdapter) List(ctx context.Context, labelFilter map[string]string) ([]domain.WorkloadStatus, error) {
	items, err := a.backend.ListContainers(ctx, labelFilter)
	if err != nil {
		return nil, err
	}
	out := make([]domain.WorkloadStatus, 0, len(items))
	for _, it := range items {
		st := domain.WorkloadCreated
		if it.Running {
			st = domain.WorkloadRunning
		}
		out = append(out, domain.WorkloadStatus{
			ID:      it.ID,
			Runtime: domain.RuntimeContainerd,
			State:   st,
			PID:     it.PID,
			Labels:  it.Labels,
		})
	}
	return out, nil
}

type ctrWorkloadHandle struct {
	id         string
	task       workloadTask
	startedAt  time.Time
	statusPath string
	stopWait   time.Duration
	logFile    *os.File
	done       chan struct{}
	mu         sync.Mutex
	exitRec    domain.ExitRecord
	waitErr    error
}

func (h *ctrWorkloadHandle) ID() string { return h.id }

func (h *ctrWorkloadHandle) monitor() {
	defer close(h.done)
	code, exitedAt, err := h.task.Wait(context.Background())
	if h.logFile != nil {
		_ = h.logFile.Close()
	}
	if exitedAt.IsZero() {
		exitedAt = time.Now().UTC()
	}
	rec := domain.ExitRecord{
		ExitCode:   int(code),
		OOMKilled:  err == nil && h.task.OOMKilled(),
		StartedAt:  h.startedAt,
		FinishedAt: exitedAt,
	}
	if err != nil {
		rec.Error = err.Error()
	}
	if h.statusPath != "" {
		if werr := domain.WriteExitRecord(h.statusPath, rec); werr != nil && err == nil {
			err = werr
		}
	}
	h.mu.Lock()
	h.exitRec = rec
	h.waitErr = err
	h.mu.Unlock()
}

func (h *ctrWorkloadHandle) Wait(ctx context.Context) (domain.ExitRecord, error) {
	select {
	case <-h.done:
		h.mu.Lock()
		rec, err := h.exitRec, h.waitErr
		h.mu.Unlock()
		return rec, err
	case <-ctx.Done():
		_ = h.task.Stop(context.Background(), minDuration(h.stopWait, 2*time.Second))
		<-h.done
		return domain.ExitRecord{}, ctx.Err()
	}
}

func (h *ctrWorkloadHandle) Kill(ctx context.Context, sig syscall.Signal) error {
	return h.task.Kill(ctx, sig)
}

func (h *ctrWorkloadHandle) Stop(ctx context.Context, timeout time.Duration) error {
	return h.task.Stop(ctx, timeout)
}

func minDuration(a, fallback time.Duration) time.Duration {
	if a > 0 {
		return a
	}
	return fallback
}

func combineWriters(a *os.File, b io.Writer) io.Writer {
	switch {
	case a != nil && b != nil:
		return io.MultiWriter(a, b)
	case a != nil:
		return a
	default:
		return b
	}
}

func trimLogBytes(data []byte, tail int, maxBytes int64) []byte {
	if tail > 0 {
		lines := strings.SplitAfter(string(data), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > tail {
			data = []byte(strings.Join(lines[len(lines)-tail:], ""))
		}
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		data = data[int64(len(data))-maxBytes:]
	}
	return data
}

func createOptsFromWorkload(spec domain.WorkloadSpec) ([]domain.CreateOpt, error) {
	var opts []domain.CreateOpt
	hostname := spec.Hostname
	if hostname == "" && spec.Name != "" {
		hostname = spec.Name
	}
	if hostname != "" {
		opts = append(opts, domain.WithHostname(hostname))
	}
	if len(spec.Command) > 0 {
		opts = append(opts, domain.WithCommand(spec.Command))
	}
	if len(spec.Env) > 0 {
		opts = append(opts, domain.WithEnv(spec.Env))
	}
	if spec.WorkDir != "" {
		opts = append(opts, domain.WithWorkDir(spec.WorkDir))
	}
	if spec.Resources.MemoryBytes > 0 {
		opts = append(opts, domain.WithMemoryLimit(spec.Resources.MemoryBytes))
	}
	if spec.Resources.CPUQuota > 0 || spec.Resources.CPUWeight > 0 {
		opts = append(opts, domain.WithCPULimit(spec.Resources.CPUQuota, spec.Resources.CPUPeriod, spec.Resources.CPUWeight))
	}
	if spec.Resources.MemlockUnlimited {
		opts = append(opts, domain.WithMemlockUnlimited())
	}
	switch spec.Network.Mode {
	case domain.NetworkHost:
		opts = append(opts, domain.WithHostNetwork())
	case domain.NetworkNetNS:
		opts = append(opts, domain.WithNetNS(spec.Network.NetNSPath))
	case domain.NetworkNone:
		// a private network namespace: runc brings up lo there, and nothing else exists
		opts = append(opts, domain.WithIsolatedNetwork())
	}
	if spec.Network.ResolvConfPath != "" && spec.Network.Mode != domain.NetworkNone {
		opts = append(opts, domain.WithResolvConf(spec.Network.ResolvConfPath))
	}
	var binds []domain.Mount
	var tmpfs []domain.TmpfsMount
	for _, m := range spec.Mounts {
		switch m.Type {
		case domain.MountBind, domain.MountDrive:
			binds = append(binds, domain.Mount{HostPath: m.Source, ContainerPath: m.Target, ReadOnly: m.ReadOnly})
		case domain.MountTmpfs:
			tmpfs = append(tmpfs, domain.TmpfsMount{ContainerPath: m.Target, SizeBytes: m.SizeBytes})
		}
	}
	if len(binds) > 0 {
		opts = append(opts, domain.WithMounts(binds))
	}
	if len(tmpfs) > 0 {
		opts = append(opts, domain.WithTmpfsMounts(tmpfs))
	}
	if len(spec.Devices) > 0 {
		devs := make([]domain.DeviceInfo, 0, len(spec.Devices))
		for _, d := range spec.Devices {
			perms := d.Permissions
			if perms == "" {
				perms = "rwm"
			}
			devs = append(devs, domain.DeviceInfo{
				HostPath:      d.HostPath,
				ContainerPath: d.ContainerPath,
				Permissions:   perms,
				GID:           d.GID,
			})
		}
		opts = append(opts, domain.WithDevices(devs))
	}
	if spec.StopSignal != 0 {
		opts = append(opts, domain.WithStopSignal(spec.StopSignal))
	}
	if spec.LogPath != "" {
		opts = append(opts, domain.WithLogPath(spec.LogPath))
	}
	return opts, nil
}

// Keep unused errors import guard clean if no sentinel checks added yet.
var _ = errors.Is
