// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	apievents "github.com/containerd/containerd/api/events"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeTask struct {
	pid     int
	release chan struct{}
	exit    uint32
	stopped bool
	mu      sync.Mutex
	stdout  io.Writer
	outData string
	oom     bool
}

func (t *fakeTask) PID() int { return t.pid }

func (t *fakeTask) OOMKilled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.oom
}

func (t *fakeTask) Wait(ctx context.Context) (uint32, time.Time, error) {
	select {
	case <-t.release:
		if t.stdout != nil && t.outData != "" {
			_, _ = io.WriteString(t.stdout, t.outData)
		}
		t.mu.Lock()
		code := t.exit
		t.mu.Unlock()
		return code, time.Now().UTC(), nil
	case <-ctx.Done():
		return 0, time.Now().UTC(), ctx.Err()
	}
}

func (t *fakeTask) Kill(_ context.Context, _ syscall.Signal) error {
	t.mu.Lock()
	t.exit = 137
	t.mu.Unlock()
	select {
	case <-t.release:
	default:
		close(t.release)
	}
	return nil
}

func (t *fakeTask) Stop(_ context.Context, _ time.Duration) error {
	t.mu.Lock()
	t.stopped = true
	t.exit = 143
	t.mu.Unlock()
	select {
	case <-t.release:
	default:
		close(t.release)
	}
	return nil
}

type fakeBackend struct {
	mu          sync.Mutex
	handlers    map[string]string
	containers  map[string]bool
	lingerAfter bool
	nextTask    *fakeTask
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		handlers:   map[string]string{},
		containers: map[string]bool{},
	}
}

func (b *fakeBackend) CreateWithLabels(_ context.Context, id, _, handler string, _ map[string]string, _ ...domain.CreateOpt) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[id] = handler
	b.containers[id] = true
	return nil
}

func (b *fakeBackend) StartTask(_ context.Context, _ string, stdout, _ io.Writer) (workloadTask, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextTask.stdout = stdout
	return b.nextTask, nil
}

func (b *fakeBackend) StopContainer(context.Context, string, time.Duration) error { return nil }

func (b *fakeBackend) DeleteContainer(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.lingerAfter {
		delete(b.containers, id)
	}
	return nil
}

func (b *fakeBackend) ContainerInfo(_ context.Context, id string) (containerInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return containerInfo{ID: id, Exists: b.containers[id]}, nil
}

func (b *fakeBackend) ListContainers(context.Context, map[string]string) ([]containerInfo, error) {
	return nil, nil
}

func TestWorkloadAdapter_RunLogsPersistExitAndTeardown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "step.log")
	statusPath := filepath.Join(dir, "step.status.json")

	b := newFakeBackend()
	rel := make(chan struct{})
	b.nextTask = &fakeTask{pid: 4242, release: rel, exit: 7, outData: "line1\nline2\n"}
	adapter := newWorkloadAdapterWithBackend(b)

	var stream bytes.Buffer
	h, err := adapter.Run(context.Background(), domain.WorkloadSpec{
		ID:              "step-1",
		Isolation:       domain.IsolationKata,
		Image:           "ghcr.io/example/step@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		RequireDigest:   true,
		LogPath:         logPath,
		StatusPath:      statusPath,
		Stdout:          &stream,
		RunToCompletion: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if b.handlers["step-1"] != handlerKata {
		t.Errorf("handler = %q, want %q", b.handlers["step-1"], handlerKata)
	}

	close(rel)
	rec, err := h.Wait(context.Background())
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if rec.ExitCode != 7 {
		t.Errorf("ExitCode = %d, want 7", rec.ExitCode)
	}

	persisted, err := domain.ReadExitRecord(statusPath)
	if err != nil || persisted.ExitCode != 7 {
		t.Fatalf("persisted ExitRecord = %+v, err=%v", persisted, err)
	}
	if stream.String() != "line1\nline2\n" {
		t.Errorf("stream output = %q", stream.String())
	}
	logs, err := adapter.Logs(context.Background(), "step-1", 1, 1024)
	if err != nil || string(logs) != "line2\n" {
		t.Errorf("Logs(tail=1) = %q, err=%v", string(logs), err)
	}

	if err := adapter.Teardown(context.Background(), "step-1"); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
}

func TestWorkloadAdapter_WaitKillOnCancelAndVerifiedTeardownError(t *testing.T) {
	t.Parallel()
	b := newFakeBackend()
	ft := &fakeTask{pid: 99, release: make(chan struct{})}
	b.nextTask = ft
	b.lingerAfter = true
	adapter := newWorkloadAdapterWithBackend(b)

	h, err := adapter.Run(context.Background(), domain.WorkloadSpec{
		ID:    "step-cancel",
		Image: "alpine:latest",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait(canceled) = %v, want context.Canceled", err)
	}
	if !ft.stopped {
		t.Errorf("expected task Stop on canceled Wait")
	}

	if err := adapter.Teardown(context.Background(), "step-cancel"); err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Fatalf("Teardown on lingering container = %v, want verification error", err)
	}
}

// The exit record of a task killed for memory says so, on disk and from Wait.
func TestWorkloadAdapter_ExitRecordReportsOOM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "step.status.json")
	b := newFakeBackend()
	rel := make(chan struct{})
	b.nextTask = &fakeTask{pid: 7, release: rel, exit: 137, oom: true}
	adapter := newWorkloadAdapterWithBackend(b)
	h, err := adapter.Run(context.Background(), domain.WorkloadSpec{
		ID:         "step-oom",
		Image:      "ghcr.io/example/step:1",
		StatusPath: statusPath,
		Resources:  domain.ResourceLimits{MemoryBytes: 1 << 20},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	close(rel)
	rec, err := h.Wait(context.Background())
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if rec.ExitCode != 137 || !rec.OOMKilled {
		t.Errorf("Wait record = %+v, want 137 and OOMKilled", rec)
	}
	disk, err := domain.ReadExitRecord(statusPath)
	if err != nil {
		t.Fatalf("ReadExitRecord: %v", err)
	}
	if !disk.OOMKilled {
		t.Errorf("persisted record = %+v, want OOMKilled", disk)
	}
}

func TestExitOOM(t *testing.T) {
	t.Parallel()
	inspected := 0
	newW := func(info exitInfo) *exitWatcher {
		return &exitWatcher{
			inspect: func(context.Context, string) exitInfo { inspected++; return info },
			oom:     map[string]struct{}{},
		}
	}
	ctx := context.Background()

	// A clean exit is never looked into.
	if exitOOM(ctx, newW(exitInfo{oomKill: true}), "c", 0) || inspected != 0 {
		t.Errorf("clean exit: oom reported or inspected (%d)", inspected)
	}
	// The cgroup counted a kill of a child; the init process exited 2.
	if !exitOOM(ctx, newW(exitInfo{oomKill: true}), "c", 2) {
		t.Error("cgroup oom_kill with exit 2 not reported")
	}
	// An OOM event came before the exit.
	w := newW(exitInfo{})
	w.handle(ctx, &apievents.TaskOOM{ContainerID: "c"})
	if !exitOOM(ctx, w, "c", 137) {
		t.Error("OOM event not reported")
	}
	if len(w.oom) != 0 {
		t.Errorf("OOM event left over: %v", w.oom)
	}
	// SIGKILL with no evidence (settle 0) is not an OOM kill.
	if exitOOM(ctx, newW(exitInfo{}), "c", 137) {
		t.Error("plain SIGKILL reported as OOM")
	}
}
