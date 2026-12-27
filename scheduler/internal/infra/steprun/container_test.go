// SPDX-License-Identifier: Apache-2.0
package steprun_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

type fakeWorkloadHandle struct {
	id       string
	waitCh   chan rootdomain.ExitRecord
	stopErr  error
	stopHits int
	mu       sync.Mutex
}

func newFakeHandle(id string) *fakeWorkloadHandle {
	return &fakeWorkloadHandle{
		id:     id,
		waitCh: make(chan rootdomain.ExitRecord, 1),
	}
}

func (h *fakeWorkloadHandle) ID() string { return h.id }

func (h *fakeWorkloadHandle) Wait(ctx context.Context) (rootdomain.ExitRecord, error) {
	select {
	case rec := <-h.waitCh:
		return rec, nil
	case <-ctx.Done():
		return rootdomain.ExitRecord{}, ctx.Err()
	}
}

func (h *fakeWorkloadHandle) Kill(_ context.Context, _ syscall.Signal) error { return nil }

func (h *fakeWorkloadHandle) Stop(_ context.Context, _ time.Duration) error {
	h.mu.Lock()
	h.stopHits++
	err := h.stopErr
	h.mu.Unlock()
	select {
	case h.waitCh <- rootdomain.ExitRecord{ExitCode: 143}:
	default:
	}
	return err
}

type fakeWorkloadRuntime struct {
	mu          sync.Mutex
	runSpecs    []rootdomain.WorkloadSpec
	handles     map[string]*fakeWorkloadHandle
	statuses    map[string]rootdomain.WorkloadStatus
	statusErrs  map[string]error
	stopCalls   []string
	teardownIDs []string
	teardownErr error
}

func newFakeWorkloadRuntime() *fakeWorkloadRuntime {
	return &fakeWorkloadRuntime{
		handles:    make(map[string]*fakeWorkloadHandle),
		statuses:   make(map[string]rootdomain.WorkloadStatus),
		statusErrs: make(map[string]error),
	}
}

func (f *fakeWorkloadRuntime) Kind() rootdomain.RuntimeKind { return rootdomain.RuntimeContainerd }

func (f *fakeWorkloadRuntime) Run(_ context.Context, spec rootdomain.WorkloadSpec) (rootdomain.WorkloadHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runSpecs = append(f.runSpecs, spec)
	h := newFakeHandle(spec.ID)
	f.handles[spec.ID] = h
	f.statuses[spec.ID] = rootdomain.WorkloadStatus{
		ID:      spec.ID,
		Runtime: rootdomain.RuntimeContainerd,
		State:   rootdomain.WorkloadRunning,
		PID:     4242,
	}
	return h, nil
}

func (f *fakeWorkloadRuntime) Status(_ context.Context, id string) (rootdomain.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.statusErrs[id]; err != nil {
		return rootdomain.WorkloadStatus{}, err
	}
	st, ok := f.statuses[id]
	if !ok {
		return rootdomain.WorkloadStatus{}, rootdomain.ErrWorkloadNotFound
	}
	return st, nil
}

func (*fakeWorkloadRuntime) Logs(_ context.Context, _ string, _ int, _ int64) ([]byte, error) {
	return nil, nil
}

func (f *fakeWorkloadRuntime) Stop(_ context.Context, id string, _ time.Duration) error {
	f.mu.Lock()
	f.stopCalls = append(f.stopCalls, id)
	h := f.handles[id]
	f.mu.Unlock()
	if h != nil {
		_ = h.Stop(context.Background(), time.Second)
	}
	return nil
}

func (f *fakeWorkloadRuntime) Teardown(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.teardownIDs = append(f.teardownIDs, id)
	delete(f.statuses, id)
	return f.teardownErr
}

func (*fakeWorkloadRuntime) List(_ context.Context, _ map[string]string) ([]rootdomain.WorkloadStatus, error) {
	return nil, nil
}

type fakeInventoryProvider struct {
	inv rootdomain.HostInventory
	err error
}

func (p fakeInventoryProvider) Probe(_ context.Context) (rootdomain.HostInventory, error) {
	return p.inv, p.err
}

func TestContainerRunner_StartOOMAndStopTeardown(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	inv := fakeInventoryProvider{
		inv: rootdomain.HostInventory{
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
			},
			Capabilities: map[string]bool{"amdgpu": true},
		},
	}
	r := &steprun.ContainerRunner{
		Runtime:       rt,
		Inventory:     inv,
		DefaultImage:  "ghcr.io/example/step@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		RequireDigest: true,
		Poll:          5 * time.Millisecond,
		StopTimeout:   time.Second,
	}
	if !r.Detached() {
		t.Fatal("ContainerRunner must report Detached() == true")
	}

	dir := t.TempDir()
	statusPath := filepath.Join(dir, "step.status.json")
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:          "nexus-step-j1-1-r0",
		Argv:          []string{"/bin/sh", "-c", "echo hi"},
		Dir:           "/work",
		Env:           map[string]string{"FOO": "bar"},
		LogPath:       filepath.Join(dir, "step.log"),
		StatusPath:    statusPath,
		Properties:    []string{"MemoryMax=4G", "CPUWeight=200"},
		DeviceClasses: []rootdomain.DeviceClass{rootdomain.DeviceClassGPU},
		Capabilities:  []string{"amdgpu"},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if proc.PID() != 4242 {
		t.Errorf("PID() = %d, want 4242", proc.PID())
	}
	h := proc.Handle()
	if h.Unit != "nexus-step-j1-1-r0" || h.Status != statusPath {
		t.Fatalf("unexpected handle: %+v", h)
	}

	rt.mu.Lock()
	spec := rt.runSpecs[0]
	handle := rt.handles[h.Unit]
	rt.mu.Unlock()

	if spec.Resources.MemoryBytes != 4<<30 {
		t.Errorf("MemoryBytes = %d, want %d", spec.Resources.MemoryBytes, 4<<30)
	}
	if spec.Resources.CPUWeight != 200 {
		t.Errorf("CPUWeight = %d, want 200", spec.Resources.CPUWeight)
	}
	if len(spec.Devices) != 1 || spec.Devices[0].HostPath != "/dev/kfd" {
		t.Errorf("resolved devices = %+v, want /dev/kfd", spec.Devices)
	}

	// Simulate OOM exit reported via workload handle.
	handle.waitCh <- rootdomain.ExitRecord{ExitCode: 137, OOMKilled: true}
	<-proc.Done()

	if proc.ExitCode() != 137 {
		t.Errorf("ExitCode() = %d, want 137", proc.ExitCode())
	}
	oom, ok := proc.(domain.OOMReporter)
	if !ok || !oom.OOMKilled() {
		t.Errorf("OOMKilled() = %v (implements=%v), want true", oom != nil && oom.OOMKilled(), ok)
	}

	proc.Stop(context.Background())

	rt.mu.Lock()
	teardowns := append([]string(nil), rt.teardownIDs...)
	rt.mu.Unlock()
	if len(teardowns) != 1 || teardowns[0] != h.Unit {
		t.Errorf("Teardown calls = %v, want [%s]", teardowns, h.Unit)
	}
}

func TestContainerRunner_RejectsMissingClaimOrNonDigestImage(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/step:latest")
	r.RequireDigest = true

	dir := t.TempDir()
	_, err := r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-bad-digest",
		Argv:       []string{"/bin/true"},
		StatusPath: filepath.Join(dir, "s.status.json"),
	})
	if err == nil {
		t.Fatal("expected error for mutable tag when RequireDigest is enabled")
	}

	r.DefaultImage = "ghcr.io/example/step@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	r.Inventory = fakeInventoryProvider{inv: rootdomain.HostInventory{}}
	_, err = r.Start(context.Background(), domain.StepCommand{
		Name:          "nexus-step-missing-npu",
		Argv:          []string{"/bin/true"},
		StatusPath:    filepath.Join(dir, "s2.status.json"),
		DeviceClasses: []rootdomain.DeviceClass{rootdomain.DeviceClassNPU},
	})
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected ErrValidation, got %v", err)
	}
}

func TestContainerRunner_AttachFinishedRunningAndGone(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	r := &steprun.ContainerRunner{
		Runtime:     rt,
		Poll:        5 * time.Millisecond,
		StopTimeout: time.Second,
	}

	dir := t.TempDir()
	doneStatus := filepath.Join(dir, "done.status.json")
	if err := rootdomain.WriteExitRecord(doneStatus, rootdomain.ExitRecord{ExitCode: 42, OOMKilled: true}); err != nil {
		t.Fatalf("WriteExitRecord: %v", err)
	}
	proc, st := r.Attach(context.Background(), domain.StepHandle{Unit: "done-step", Status: doneStatus})
	if st != domain.StepFinished || proc == nil {
		t.Fatalf("Attach(done) = (%v, %v), want StepFinished", proc, st)
	}
	<-proc.Done()
	if proc.ExitCode() != 42 || !proc.(domain.OOMReporter).OOMKilled() {
		t.Errorf("finished exit=%d oom=%v, want 42 / true", proc.ExitCode(), proc.(domain.OOMReporter).OOMKilled())
	}

	// Missing container and no exit record -> StepGone.
	if p, s := r.Attach(context.Background(), domain.StepHandle{Unit: "missing", Status: filepath.Join(dir, "missing.json")}); s != domain.StepGone || p != nil {
		t.Fatalf("Attach(missing) = (%v, %v), want (nil, StepGone)", p, s)
	}

	// Running container detected via Runtime.Status, then stopped cleanly via Teardown.
	runningStatus := filepath.Join(dir, "running.status.json")
	rt.mu.Lock()
	rt.statuses["run-step"] = rootdomain.WorkloadStatus{
		ID:    "run-step",
		State: rootdomain.WorkloadRunning,
		PID:   777,
	}
	rt.mu.Unlock()

	proc, st = r.Attach(context.Background(), domain.StepHandle{Unit: "run-step", Status: runningStatus})
	if st != domain.StepRunning || proc == nil || proc.PID() != 777 {
		t.Fatalf("Attach(running) = (%v, %v), want StepRunning pid 777", proc, st)
	}
	proc.Stop(context.Background())
	<-proc.Done()

	rt.mu.Lock()
	teardowns := append([]string(nil), rt.teardownIDs...)
	rt.mu.Unlock()
	if len(teardowns) != 1 || teardowns[0] != "run-step" {
		t.Errorf("Teardown calls = %v, want [run-step]", teardowns)
	}
}

func TestContainerRunner_PassesVolumesAndKataRuntime(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/default:latest")

	dir := t.TempDir()
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-kata-vol",
		Image:      "ghcr.io/example/builder:1",
		Runtime:    "kata",
		Argv:       []string{"cargo", "build"},
		Dir:        "/workspace/demo",
		Volumes:    []string{"/srv/ram:/srv/ram", "/mnt/cache:/cache:ro"},
		StatusPath: filepath.Join(dir, "kata.status.json"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rt.handles["nexus-step-kata-vol"].waitCh <- rootdomain.ExitRecord{ExitCode: 0}
	<-proc.Done()

	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.runSpecs) != 1 {
		t.Fatalf("expected 1 runSpec, got %d", len(rt.runSpecs))
	}
	sp := rt.runSpecs[0]
	if sp.Isolation != rootdomain.IsolationKata {
		t.Errorf("Isolation = %q, want %q", sp.Isolation, rootdomain.IsolationKata)
	}
	if len(sp.Mounts) != 3 {
		t.Fatalf("Mounts = %+v, want 3 bind mounts (workdir + 2 volumes)", sp.Mounts)
	}
	if sp.Mounts[1].Source != "/srv/ram" || sp.Mounts[1].ReadOnly {
		t.Errorf("Mount[1] = %+v, want /srv/ram rw", sp.Mounts[1])
	}
	if sp.Mounts[2].Source != "/mnt/cache" || !sp.Mounts[2].ReadOnly {
		t.Errorf("Mount[2] = %+v, want /mnt/cache ro", sp.Mounts[2])
	}
}

// An offline step runs with NetworkNone; kata cannot have it.
func TestContainerRunner_NetworkNone(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/default:latest")
	dir := t.TempDir()
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:        "nexus-step-offline",
		Image:       "ghcr.io/example/tts:1",
		Argv:        []string{"speak"},
		Dir:         "/work",
		StatusPath:  filepath.Join(dir, "off.status.json"),
		Network:     rootdomain.NetworkNone,
		MemoryBytes: 2 << 30,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rt.handles["nexus-step-offline"].waitCh <- rootdomain.ExitRecord{ExitCode: 0}
	<-proc.Done()
	rt.mu.Lock()
	sp := rt.runSpecs[0]
	rt.mu.Unlock()
	if sp.Network.Mode != rootdomain.NetworkNone {
		t.Errorf("Network.Mode = %q, want none", sp.Network.Mode)
	}
	if sp.Resources.MemoryBytes != 2<<30 {
		t.Errorf("MemoryBytes = %d, want 2 GiB", sp.Resources.MemoryBytes)
	}

	_, err = r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-kata-offline",
		Image:      "ghcr.io/example/tts:1",
		Runtime:    "kata",
		Argv:       []string{"speak"},
		StatusPath: filepath.Join(dir, "k.status.json"),
		Network:    rootdomain.NetworkNone,
	})
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("kata with network none: %v, want ErrValidation", err)
	}
}

// A step of a job attempt bridged to devices other nodes own joins the
// attempt's own network namespace; the host's namespace is refused.
func TestContainerRunner_AttemptNetNS(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/default:latest")
	dir := t.TempDir()
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-attempt",
		Image:      "ghcr.io/example/adb:1",
		Argv:       []string{"adb", "devices"},
		StatusPath: filepath.Join(dir, "a.status.json"),
		Network:    rootdomain.NetworkNetNS,
		NetNSPath:  "/run/netns/job-attempt-att-1",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rt.handles["nexus-step-attempt"].waitCh <- rootdomain.ExitRecord{ExitCode: 0}
	<-proc.Done()
	rt.mu.Lock()
	sp := rt.runSpecs[0]
	rt.mu.Unlock()
	if sp.Network.Mode != rootdomain.NetworkNetNS || sp.Network.NetNSPath != "/run/netns/job-attempt-att-1" {
		t.Errorf("Network = %+v, want the attempt's netns", sp.Network)
	}
	for _, ns := range []string{"", "/proc/1/ns/net", "/proc/self/ns/net"} {
		_, err = r.Start(context.Background(), domain.StepCommand{
			Name:       "nexus-step-hostns",
			Image:      "ghcr.io/example/adb:1",
			Argv:       []string{"adb"},
			StatusPath: filepath.Join(dir, "h.status.json"),
			Network:    rootdomain.NetworkNetNS,
			NetNSPath:  ns,
		})
		if !errors.Is(err, rootdomain.ErrValidation) {
			t.Errorf("netns %q: %v, want ErrValidation", ns, err)
		}
	}
}

// fakeClock hands out the channels a time limit waits on, so a test fires them.
type fakeClock struct {
	now   time.Time
	mu    sync.Mutex
	waits []time.Duration
	fire  chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), fire: make(chan time.Time, 1)}
}

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	return c.fire
}

func (c *fakeClock) waited() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The step's labels name its job and step, and its own time limit stops it and is
// recorded like an exit.
func TestContainerRunner_LabelsAndTimeLimit(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	clk := newFakeClock()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/default:latest")
	r.Now, r.After = clk.Now, clk.After

	dir := t.TempDir()
	statusPath := filepath.Join(dir, "lim.status.json")
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-j9-1-r0",
		JobID:      "j9",
		Step:       "01-build",
		Argv:       []string{"sleep", "inf"},
		StatusPath: statusPath,
		MaxSeconds: 90,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rt.mu.Lock()
	sp := rt.runSpecs[0]
	h := rt.handles["nexus-step-j9-1-r0"]
	rt.mu.Unlock()
	if sp.Labels[domain.LabelJob] != "j9" || sp.Labels[domain.LabelStep] != "01-build" {
		t.Errorf("labels = %v, want job j9 and step 01-build", sp.Labels)
	}
	if got, want := sp.Labels[domain.LabelStepDeadline], "2026-12-22T10:01:30Z"; got != want {
		t.Errorf("deadline label = %q, want %q", got, want)
	}
	waitFor(t, "the time limit to be armed", func() bool { return len(clk.waited()) == 1 })
	if w := clk.waited()[0]; w != 90*time.Second {
		t.Errorf("time limit armed for %v, want 90s", w)
	}
	select {
	case <-proc.Done():
		t.Fatal("step done before its time limit")
	default:
	}

	clk.fire <- clk.now
	select {
	case <-proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("step not stopped at its time limit")
	}
	h.mu.Lock()
	stops := h.stopHits
	h.mu.Unlock()
	if stops != 1 {
		t.Errorf("Stop calls = %d, want 1", stops)
	}
	if proc.ExitCode() != 143 {
		t.Errorf("ExitCode() = %d, want 143", proc.ExitCode())
	}
	rec, err := rootdomain.ReadExitRecord(statusPath)
	if err != nil {
		t.Fatalf("ReadExitRecord: %v", err)
	}
	if rec.Reason != rootdomain.ExitReasonTimeLimit || rec.ExitCode != 143 {
		t.Errorf("record = %+v, want reason %q and exit 143", rec, rootdomain.ExitReasonTimeLimit)
	}
}

// A step without a time limit gets no deadline and is never stopped by the runner.
func TestContainerRunner_NoTimeLimit(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	clk := newFakeClock()
	r := steprun.NewContainerRunner(rt, "ghcr.io/example/default:latest")
	r.Now, r.After = clk.Now, clk.After
	dir := t.TempDir()
	proc, err := r.Start(context.Background(), domain.StepCommand{
		Name:       "nexus-step-free",
		Argv:       []string{"true"},
		StatusPath: filepath.Join(dir, "free.status.json"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rt.handles["nexus-step-free"].waitCh <- rootdomain.ExitRecord{ExitCode: 0}
	<-proc.Done()
	rt.mu.Lock()
	sp := rt.runSpecs[0]
	rt.mu.Unlock()
	if _, ok := sp.Labels[domain.LabelStepDeadline]; ok {
		t.Errorf("deadline label set without a time limit: %v", sp.Labels)
	}
	if len(clk.waited()) != 0 || proc.ExitCode() != 0 {
		t.Errorf("waits %v, exit %d; want none and 0", clk.waited(), proc.ExitCode())
	}
}

// After a daemon restart the step's deadline label keeps its limit; a step that then
// exits 0 after being stopped is not a success.
func TestContainerRunner_AttachKeepsTimeLimit(t *testing.T) {
	rt := newFakeWorkloadRuntime()
	clk := newFakeClock()
	r := &steprun.ContainerRunner{Runtime: rt, Poll: 2 * time.Millisecond, StopTimeout: time.Second, Now: clk.Now, After: clk.After}
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "att.status.json")
	rt.mu.Lock()
	rt.statuses["att-step"] = rootdomain.WorkloadStatus{
		ID:     "att-step",
		State:  rootdomain.WorkloadRunning,
		PID:    55,
		Labels: map[string]string{domain.LabelStepDeadline: clk.now.Add(30 * time.Second).Format(time.RFC3339Nano)},
	}
	rt.mu.Unlock()

	proc, st := r.Attach(context.Background(), domain.StepHandle{Unit: "att-step", Status: statusPath})
	if st != domain.StepRunning {
		t.Fatalf("Attach = %v, want StepRunning", st)
	}
	waitFor(t, "the time limit to be armed", func() bool { return len(clk.waited()) == 1 })
	if w := clk.waited()[0]; w != 30*time.Second {
		t.Errorf("time limit armed for %v, want 30s", w)
	}
	clk.fire <- clk.now
	waitFor(t, "the step to be stopped", func() bool {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return len(rt.stopCalls) == 1
	})
	if err := rootdomain.WriteExitRecord(statusPath, rootdomain.ExitRecord{ExitCode: 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("attached step not done")
	}
	if proc.ExitCode() != -1 {
		t.Errorf("ExitCode() = %d, want -1", proc.ExitCode())
	}
	rec, err := rootdomain.ReadExitRecord(statusPath)
	if err != nil || rec.Reason != rootdomain.ExitReasonTimeLimit || rec.ExitCode != -1 {
		t.Errorf("record = %+v (%v), want reason %q and exit -1", rec, err, rootdomain.ExitReasonTimeLimit)
	}
}
