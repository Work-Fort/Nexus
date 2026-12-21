// SPDX-License-Identifier: Apache-2.0
package podman

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestBuildRunArgs(t *testing.T) {
	t.Parallel()
	spec := domain.WorkloadSpec{
		ID:            "engine-1",
		Hostname:      "engine-host",
		Runtime:       domain.RuntimePodman,
		Image:         "ghcr.io/example/engine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		RequireDigest: true,
		Command:       []string{"--port", "8080"},
		Env:           []string{"MODEL=/models/m.gguf"},
		WorkDir:       "/app",
		User:          "1000:1000",
		Resources: domain.ResourceLimits{
			MemoryBytes:      16 << 30,
			CPUQuota:         400000,
			CPUPeriod:        100000,
			CPUWeight:        500,
			MemlockUnlimited: true,
		},
		Mounts: []domain.WorkloadMount{
			{Type: domain.MountBind, Source: "/models", Target: "/models", ReadOnly: true},
			{Type: domain.MountTmpfs, Target: "/tmp", SizeBytes: 1 << 30},
		},
		Devices: []domain.WorkloadDevice{
			{HostPath: "/dev/kfd", ContainerPath: "/dev/kfd", Permissions: "rwm", Shared: true},
		},
		Network: domain.NetworkSpec{
			Mode:    domain.NetworkHost,
			Publish: []string{"127.0.0.1:8080:8080"},
		},
		Labels:      map[string]string{"nexus.engine": "llama"},
		StopSignal:  15,
		StopTimeout: 30 * time.Second,
	}

	args, err := BuildRunArgs(spec)
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--name engine-1",
		"--rm=false",
		"--hostname engine-host",
		"--memory 17179869184b --memory-swap 17179869184b",
		"--cpu-period 100000 --cpu-quota 400000",
		"--cpu-weight 500",
		"--ulimit memlock=-1:-1",
		"--mount type=bind,src=/models,dst=/models,readonly",
		"--mount type=tmpfs,dst=/tmp,tmpfs-size=1073741824",
		"--group-add keep-groups",
		"--device /dev/kfd:/dev/kfd:rwm",
		"--network=host",
		"-p 127.0.0.1:8080:8080",
		"-l nexus.engine=llama",
		"-l nexus.workload.id=engine-1",
		"-e MODEL=/models/m.gguf",
		"-w /app",
		"--user 1000:1000",
		"--stop-signal 15",
		"--stop-timeout 30",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}

	// Kata isolation must be rejected cleanly on Podman.
	kataSpec := spec
	kataSpec.Isolation = domain.IsolationKata
	if _, err := BuildRunArgs(kataSpec); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("Kata on Podman = %v, want ErrValidation", err)
	}
}

func TestBuildRunArgs_CDIDevices(t *testing.T) {
	t.Parallel()
	spec := domain.WorkloadSpec{
		ID:      "cuda-job-1",
		Runtime: domain.RuntimePodman,
		Image:   "localhost/cuda-worker:latest",
		Devices: []domain.WorkloadDevice{
			{HostPath: "nvidia.com/gpu=all", Shared: true},
			{HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128", Permissions: "rwm", Shared: true},
		},
	}
	args, err := BuildRunArgs(spec)
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--device nvidia.com/gpu=all") {
		t.Errorf("missing unmangled CDI device in %q", joined)
	}
	if strings.Contains(joined, "nvidia.com/gpu=all:") {
		t.Errorf("CDI device was mangled with :dst:perms in %q", joined)
	}
	if !strings.Contains(joined, "--device /dev/dri/renderD128:/dev/dri/renderD128:rwm") {
		t.Errorf("missing raw device in %q", joined)
	}
}

func TestSystemdRunArgs_IncludesExecStopPost(t *testing.T) {
	t.Parallel()
	args := SystemdRunArgs("nexus-engine", "c-1", 45*time.Second, []string{"podman", "run", "img"})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--property=TimeoutStopSec=45") {
		t.Errorf("missing TimeoutStopSec in %q", joined)
	}
	if !strings.Contains(joined, "--property=ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 c-1") {
		t.Errorf("missing ExecStopPost in %q", joined)
	}
	if !slices.Equal(args[len(args)-4:], []string{"--", "podman", "run", "img"}) {
		t.Errorf("unexpected tail args: %v", args)
	}
}

type fakeProc struct {
	pid     int
	release chan struct{}
	code    int
	killed  bool
	stdout  io.Writer
	out     string
	mu      sync.Mutex
}

func (p *fakeProc) PID() int { return p.pid }

func (p *fakeProc) Wait() (int, error) {
	<-p.release
	if p.stdout != nil && p.out != "" {
		_, _ = io.WriteString(p.stdout, p.out)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code, nil
}

func (p *fakeProc) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.code = 137
	p.mu.Unlock()
	select {
	case <-p.release:
	default:
		close(p.release)
	}
	return nil
}

type fakeRunner struct {
	mu            sync.Mutex
	calls         [][]string
	proc          *fakeProc
	inspectOut    string
	psOut         string
	logsOut       string
	statusInspect string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	inspectOut := f.inspectOut
	psOut := f.psOut
	logsOut := f.logsOut
	statusInspect := f.statusInspect
	f.mu.Unlock()

	if name == "podman" && len(args) > 0 {
		switch args[0] {
		case "inspect":
			if len(args) > 2 && strings.Contains(args[2], ".State.Status") {
				return []byte(statusInspect), nil
			}
			return []byte(inspectOut), nil
		case "ps":
			return []byte(psOut), nil
		case "logs":
			return []byte(logsOut), nil
		}
	}
	return nil, nil
}

func (f *fakeRunner) Start(_ context.Context, name string, args []string, stdout, _ io.Writer) (Process, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.proc.stdout = stdout
	p := f.proc
	f.mu.Unlock()
	return p, nil
}

func TestPodmanRuntime_RunOOMKilledExitAndVerifiedTeardown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pod.log")
	statusPath := filepath.Join(dir, "pod.status.json")

	rel := make(chan struct{})
	fr := &fakeRunner{
		proc:          &fakeProc{pid: 777, release: rel, code: 137, out: "oom line\n"},
		inspectOut:    "137\ttrue\n",
		statusInspect: "exited\t0\t137\ttrue\t{\"nexus.workload.id\":\"pod-1\"}\n",
		logsOut:       "oom line\n",
	}
	rt := NewWithRunner(fr)

	var stream bytes.Buffer
	h, err := rt.Run(context.Background(), domain.WorkloadSpec{
		ID:              "pod-1",
		Runtime:         domain.RuntimePodman,
		Image:           "alpine:latest",
		LogPath:         logPath,
		StatusPath:      statusPath,
		Stdout:          &stream,
		RunToCompletion: true,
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
		t.Fatalf("ExitRecord = %+v, want ExitCode=137 OOMKilled=true", rec)
	}
	persisted, err := domain.ReadExitRecord(statusPath)
	if err != nil || !persisted.OOMKilled || persisted.ExitCode != 137 {
		t.Fatalf("persisted ExitRecord = %+v, err=%v", persisted, err)
	}

	if err := rt.Teardown(context.Background(), "pod-1"); err != nil {
		t.Fatalf("Teardown when removed: %v", err)
	}

	// Lingering container in podman ps -a must fail Teardown verification.
	fr.mu.Lock()
	fr.psOut = "pod-1\n"
	fr.mu.Unlock()
	if err := rt.Teardown(context.Background(), "pod-1"); err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Fatalf("Teardown with lingering container = %v, want verification failure", err)
	}
}

func TestPodmanRuntime_WaitKillOnCancelAndDetachedUnit(t *testing.T) {
	t.Parallel()
	fr := &fakeRunner{
		proc:       &fakeProc{pid: 888, release: make(chan struct{})},
		inspectOut: "137\tfalse\n",
	}
	rt := NewWithRunner(fr)

	h, err := rt.Run(context.Background(), domain.WorkloadSpec{
		ID:      "pod-cancel",
		Runtime: domain.RuntimePodman,
		Image:   "alpine:latest",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait(canceled) = %v, want context.Canceled", err)
	}
	if !fr.proc.killed {
		t.Errorf("expected Kill on canceled Wait")
	}

	// Detached launch uses systemd-run with ExecStopPost and Teardown stops the unit.
	if _, err := rt.Run(context.Background(), domain.WorkloadSpec{
		ID:       "eng-detached",
		Runtime:  domain.RuntimePodman,
		Image:    "alpine:latest",
		Detached: true,
	}); err != nil {
		t.Fatalf("Detached Run: %v", err)
	}
	if err := rt.Teardown(context.Background(), "eng-detached"); err != nil {
		t.Fatalf("Detached Teardown: %v", err)
	}
	var sawSystemdRun, sawUnitStop bool
	for _, c := range fr.calls {
		if c[0] == "systemd-run" && strings.Contains(strings.Join(c, " "), "ExecStopPost=") {
			sawSystemdRun = true
		}
		if c[0] == "systemctl" && slices.Contains(c, "stop") && slices.Contains(c, "nexus-workload-eng-detached.service") {
			sawUnitStop = true
		}
	}
	if !sawSystemdRun || !sawUnitStop {
		t.Errorf("expected systemd-run and unit stop: sawSystemdRun=%v sawUnitStop=%v", sawSystemdRun, sawUnitStop)
	}
}

func TestBuildRunArgs_RefusesCloudAndCloudOnlyFields(t *testing.T) {
	t.Parallel()
	cases := map[string]domain.WorkloadSpec{
		"cloud kind": {ID: "w", Runtime: domain.CloudRuntimeKind("burst"), Image: "img", Timeout: time.Minute},
		"containerd": {ID: "w", Runtime: domain.RuntimeContainerd, Image: "img"},
		"unknown":    {ID: "w", Runtime: "docker", Image: "img"},
		"secrets":    {ID: "w", Runtime: domain.RuntimePodman, Image: "img", SecretRefs: map[string]string{"TOKEN": "ref"}},
		"init":       {ID: "w", Runtime: domain.RuntimePodman, Image: "img", Init: &domain.WorkloadInit{Image: "img", SharedPath: "/nexus"}},
	}
	for name, spec := range cases {
		if _, err := BuildRunArgs(spec); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: BuildRunArgs = %v, want ErrValidation", name, err)
		}
	}
	// Fields a local runtime ignores do not change the arguments.
	plain := domain.WorkloadSpec{ID: "w", Runtime: domain.RuntimePodman, Image: "img"}
	withIgnored := plain
	withIgnored.Timeout = time.Minute
	withIgnored.CPUMilli = 1000
	withIgnored.GPUs = 1
	withIgnored.DiskBytes = 1 << 30
	withIgnored.Architecture = domain.ArchARM64
	a, err := BuildRunArgs(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildRunArgs(withIgnored)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(a, " ") != strings.Join(b, " ") {
		t.Fatalf("ignored fields changed podman args:\n%v\n%v", a, b)
	}
}
